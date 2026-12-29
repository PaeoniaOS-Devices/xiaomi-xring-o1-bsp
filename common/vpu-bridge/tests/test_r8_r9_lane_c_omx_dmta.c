/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite: libomx_core_vpu DMTA v4 3616B 'DMTM' trailer guard.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../src/codec_vdi/libomx_core_vpu.c"

static void fill_trailer_sentinel(struct omx_dmta_v4_page *pg, uint8_t tag)
{
    uint8_t *tr = pg->arena + (DMTA_V4_ARENA_SIZE - DMTA_V4_MOD_TRAILER_SZ);
    for (size_t i = 0u; i < DMTA_V4_MOD_TRAILER_SZ; ++i) {
        tr[i] = (uint8_t)(tag ^ (uint8_t)(i * 13u + 7u));
    }
    tr[0] = 'M'; tr[1] = 'T'; tr[2] = 'M'; tr[3] = 'D';
}

static void check_trailer_sentinel(const struct omx_dmta_v4_page *pg, uint8_t tag)
{
    const uint8_t *tr = pg->arena + (DMTA_V4_ARENA_SIZE - DMTA_V4_MOD_TRAILER_SZ);
    assert(tr[0] == 'M' && tr[1] == 'T' && tr[2] == 'M' && tr[3] == 'D');
    for (size_t i = 4u; i < DMTA_V4_MOD_TRAILER_SZ; ++i) {
        assert(tr[i] == (uint8_t)(tag ^ (uint8_t)(i * 13u + 7u)));
    }
}

static void init_page(struct omx_dmta_v4_page *pg, uint32_t res0)
{
    memset(pg, 0, sizeof(*pg));
    pg->magic = DMTA_V4_MAGIC;
    pg->version = DMTA_V4_VERSION;
    pg->reserved0 = res0;
}

static int find_key_bytes(const struct omx_dmta_v4_page *pg, uint32_t key, uint8_t *out, uint16_t len)
{
    for (uint32_t i = 0u; i < pg->count && i < DMTA_V4_MAX_KEYS; ++i) {
        if (pg->entries[i].flags == 1u && pg->entries[i].key == key && pg->entries[i].length == len) {
            if (out) memcpy(out, pg->arena + pg->entries[i].offset, len);
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    _Static_assert(sizeof(struct omx_dmta_v4_page) == 4096u, "dmta page must be 4096B");

    struct omx_dmta_v4_page pg;
    uint8_t buf1[1808], buf2[1808], buf3[64], out[16];
    memset(buf1, 0x11, sizeof(buf1));
    memset(buf2, 0x22, sizeof(buf2));
    memset(buf3, 0x33, sizeof(buf3));

    /* T1: HAS_MOD_TRAILER -> cap 3616B exact fit, 1B overflow rejected without damaging trailer */
    init_page(&pg, DMTA_V4_FLAG_HAS_MOD_TRAILER);
    fill_trailer_sentinel(&pg, 0xA5u);
    assert(dmta_v4_effective_arena_size(&pg) == 3616u);
    dmta_v4_upsert_locked(&pg, 100u, buf1, 1808u);
    dmta_v4_upsert_locked(&pg, 101u, buf2, 1808u);
    assert(pg.arena_used == 3616u);
    assert(find_key_bytes(&pg, 100u, NULL, 1808u) == 1);
    assert(find_key_bytes(&pg, 101u, NULL, 1808u) == 1);
    check_trailer_sentinel(&pg, 0xA5u);

    uint8_t one = 0xEEu;
    dmta_v4_upsert_locked(&pg, 102u, &one, 1u);
    assert(find_key_bytes(&pg, 102u, NULL, 1u) == 0);
    assert(find_key_bytes(&pg, 100u, NULL, 1808u) == 1);
    assert(find_key_bytes(&pg, 101u, NULL, 1808u) == 1);
    check_trailer_sentinel(&pg, 0xA5u);

    /* Growing an existing key beyond 3616B must fail without deleting the existing key or trailer */
    uint8_t big[1809];
    memset(big, 0x44, sizeof(big));
    dmta_v4_upsert_locked(&pg, 101u, big, 1809u);
    assert(find_key_bytes(&pg, 101u, NULL, 1808u) == 1);
    assert(find_key_bytes(&pg, 101u, NULL, 1809u) == 0);
    check_trailer_sentinel(&pg, 0xA5u);

    /* T2: Compaction reclaims dead key space and still preserves 'DMTM' */
    uint8_t small_v[16];
    memset(small_v, 0x55, sizeof(small_v));
    dmta_v4_upsert_locked(&pg, 100u, small_v, 16u);
    assert(find_key_bytes(&pg, 100u, out, 16u) == 1 && out[0] == 0x55u);
    assert(find_key_bytes(&pg, 101u, NULL, 1808u) == 1);
    assert(pg.arena_used == 1808u + 16u);
    check_trailer_sentinel(&pg, 0xA5u);

    /* T3: Corrupt arena_used & entry overlapping trailer are neutralized safely */
    pg.arena_used = 3680u;
    pg.entries[5].key = 200u;
    pg.entries[5].offset = 3610u;
    pg.entries[5].length = 16u;
    pg.entries[5].flags = 1u;
    pg.count = 6u;
    dmta_v4_upsert_locked(&pg, 200u, small_v, 16u);
    check_trailer_sentinel(&pg, 0xA5u);
    assert(pg.arena_used <= 3616u);

    /* Overflowing uint16 offset+length in compaction */
    pg.arena_used = 0xFFFFFFF0u;
    pg.entries[6].key = 201u;
    pg.entries[6].offset = 0xFFFEu;
    pg.entries[6].length = 16u;
    pg.entries[6].flags = 1u;
    pg.count = 7u;
    dmta_v4_upsert_locked(&pg, 202u, buf3, 64u);
    check_trailer_sentinel(&pg, 0xA5u);
    assert(pg.arena_used <= 3616u);

    /* T4: Without bit 1, full 3680B arena remains usable */
    init_page(&pg, 1u /* CACHED_HEAP only */);
    assert(dmta_v4_effective_arena_size(&pg) == 3680u);
    dmta_v4_upsert_locked(&pg, 10u, buf1, 1808u);
    dmta_v4_upsert_locked(&pg, 11u, buf2, 1808u);
    dmta_v4_upsert_locked(&pg, 12u, buf3, 64u);
    assert(pg.arena_used == 3680u);
    assert(find_key_bytes(&pg, 12u, NULL, 64u) == 1);

    /* T5: dmta_v4_read_cs_from_fd ignores CS_INFO entry overlapping 'DMTM' when bit 1 set */
    int mfd = (int)syscall(__NR_memfd_create, "r8r9_omx_dmta", 1u);
    assert(mfd >= 0 && ftruncate(mfd, 8192) == 0);
    struct omx_dmta_v4_page *mp = (struct omx_dmta_v4_page *)mmap(
        NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 4096);
    assert(mp != MAP_FAILED);
    init_page(mp, DMTA_V4_FLAG_HAS_MOD_TRAILER);
    mp->count = 1u;
    mp->entries[0].key = DMTA_KEY_CS_INFO;
    mp->entries[0].offset = 3608u; /* 3608 + 16 = 3624 > 3616 */
    mp->entries[0].length = 16u;
    mp->entries[0].flags = 1u;
    uint32_t cs_bad[4] = { 4u, 5u, 4u, 2u };
    memcpy(mp->arena + 3608u, cs_bad, 16u);
    uint32_t cs_out[4] = { 0 };
    uint32_t hdr_out = 99u;
    assert(dmta_v4_read_cs_from_fd(mfd, cs_out, &hdr_out) != 0);

    /* Valid offset inside 3616B (3600 + 16 == 3616) succeeds */
    mp->entries[0].offset = 3600u;
    memcpy(mp->arena + 3600u, cs_bad, 16u);
    assert(dmta_v4_read_cs_from_fd(mfd, cs_out, &hdr_out) == 0);
    assert(cs_out[0] == 4u && cs_out[1] == 5u && cs_out[2] == 4u && cs_out[3] == 2u);
    munmap(mp, 4096u);
    close(mfd);

    /* T6: corrupt count > 32 resets used cleanly; 32-slot-full failure leaves page untouched */
    init_page(&pg, DMTA_V4_FLAG_HAS_MOD_TRAILER);
    fill_trailer_sentinel(&pg, 0x7Eu);
    pg.count = 99u;
    pg.arena_used = 3600u;
    dmta_v4_upsert_locked(&pg, 300u, buf3, 64u);
    assert(pg.count == 1u && pg.arena_used == 64u);
    assert(find_key_bytes(&pg, 300u, NULL, 64u) == 1);
    check_trailer_sentinel(&pg, 0x7Eu);

    init_page(&pg, DMTA_V4_FLAG_HAS_MOD_TRAILER);
    fill_trailer_sentinel(&pg, 0x42u);
    for (uint32_t k = 0u; k < DMTA_V4_MAX_KEYS; ++k) {
        dmta_v4_upsert_locked(&pg, 500u + k, &k, 4u);
    }
    pg.arena_used = 3615u; /* force compaction path while all 32 slots hold distinct keys */
    struct omx_dmta_v4_page snap = pg;
    uint32_t extra = 0x12345678u;
    dmta_v4_upsert_locked(&pg, 999u, &extra, 4u);
    assert(memcmp(&pg, &snap, sizeof(pg)) == 0);
    check_trailer_sentinel(&pg, 0x42u);

    /* T7: in-place update (length == len) clears duplicate key entries (trailing, leading diff-len,
     * and corrupt out-of-bounds) so last-wins and first-wins scans both see only the updated slot */
    {
        init_page(&pg, DMTA_V4_FLAG_HAS_MOD_TRAILER);
        fill_trailer_sentinel(&pg, 0x5Cu);
        uint32_t old0 = 1080u, other = 0xCAFEBABEu, stale = 1152u, upd = 1088u;
        memcpy(pg.arena + 0u, &old0, 4u);
        memcpy(pg.arena + 4u, &other, 4u);
        memcpy(pg.arena + 8u, &stale, 4u);
        pg.entries[0] = (struct omx_dmta_v4_entry){ DMTA_KEY_DIJUN_SLICE_H, 0u, 4u, 1u };
        pg.entries[1] = (struct omx_dmta_v4_entry){ 42u, 4u, 4u, 1u };
        pg.entries[2] = (struct omx_dmta_v4_entry){ DMTA_KEY_DIJUN_SLICE_H, 8u, 4u, 1u };
        pg.entries[3] = (struct omx_dmta_v4_entry){ DMTA_KEY_DIJUN_SLICE_H, 12u, 8u, 1u };
        pg.entries[4] = (struct omx_dmta_v4_entry){ DMTA_KEY_DIJUN_SLICE_H, 20u, 4u, 2u };
        pg.count = 5u;
        pg.arena_used = 24u;

        dmta_v4_upsert_locked(&pg, DMTA_KEY_DIJUN_SLICE_H, &upd, 4u);
        assert(pg.count == 5u && pg.arena_used == 24u);
        assert(pg.entries[0].flags == 1u && pg.entries[0].length == 4u && pg.entries[0].offset == 0u);
        uint32_t got = 0u, got_other = 0u;
        memcpy(&got, pg.arena + 0u, 4u);
        memcpy(&got_other, pg.arena + 4u, 4u);
        assert(got == upd && got_other == other);
        assert(pg.entries[1].flags == 1u && pg.entries[1].length == 4u);
        assert(pg.entries[2].flags == 0u && pg.entries[2].length == 0u);
        assert(pg.entries[3].flags == 0u && pg.entries[3].length == 0u);
        assert(pg.entries[4].flags == 0u && pg.entries[4].length == 0u);
        uint32_t active = 0u, last_val = 0u;
        for (uint32_t i = 0u; i < pg.count; ++i) {
            if (pg.entries[i].flags == 1u && pg.entries[i].key == DMTA_KEY_DIJUN_SLICE_H) {
                active++;
                memcpy(&last_val, pg.arena + pg.entries[i].offset, 4u);
            }
        }
        assert(active == 1u && last_val == upd);
        check_trailer_sentinel(&pg, 0x5Cu);

        /* Leading different-length + leading OOB + trailing duplicate */
        init_page(&pg, DMTA_V4_FLAG_HAS_MOD_TRAILER);
        fill_trailer_sentinel(&pg, 0x6Du);
        uint32_t v111 = 111u, v222 = 222u, v333 = 333u;
        memcpy(pg.arena + 2u, &v111, 4u);
        memcpy(pg.arena + 6u, &v222, 4u);
        pg.entries[0] = (struct omx_dmta_v4_entry){ 777u, 0u, 2u, 1u };
        pg.entries[1] = (struct omx_dmta_v4_entry){ 777u, 3614u, 4u, 1u };
        pg.entries[2] = (struct omx_dmta_v4_entry){ 777u, 2u, 4u, 1u };
        pg.entries[3] = (struct omx_dmta_v4_entry){ 777u, 6u, 4u, 1u };
        pg.count = 4u;
        pg.arena_used = 10u;
        dmta_v4_upsert_locked(&pg, 777u, &v333, 4u);
        assert(pg.entries[0].flags == 0u && pg.entries[0].length == 0u);
        assert(pg.entries[1].flags == 0u && pg.entries[1].length == 0u);
        assert(pg.entries[2].flags == 1u && pg.entries[2].length == 4u && pg.entries[2].offset == 2u);
        assert(pg.entries[3].flags == 0u && pg.entries[3].length == 0u);
        memcpy(&got, pg.arena + 2u, 4u);
        assert(got == v333);
        check_trailer_sentinel(&pg, 0x6Du);
    }

    /* T8 (P0-3-C): init_surface_dmta_v4_buffer sets META_FLAG_CACHED_HEAP strictly by heap_used */
    {
        const uint32_t aligned_px = 4096u;
        const uint32_t total_sz = 8192u;
        uint8_t *buf = (uint8_t *)calloc(1u, total_sz);
        assert(buf != NULL);
        struct omx_dmta_v4_page *tail = (struct omx_dmta_v4_page *)(void *)(buf + aligned_px);

        assert(DIJUN_VPU_HEAP_SYSTEM_UNCACHED == 4u && DIJUN_VPU_HEAP_LEGACY_DMA_HEAP == 1u);
        init_surface_dmta_v4_buffer(-1, buf, aligned_px, total_sz, 64u, 32u, 64u, 32u,
                                    OHOS_PIXEL_FMT_YCBCR_420_SP, DIJUN_VPU_HEAP_SYSTEM_UNCACHED);
        assert(tail->magic == DMTA_V4_MAGIC && tail->version == DMTA_V4_VERSION);
        assert(tail->reserved0 == 0u);

        init_surface_dmta_v4_buffer(-1, buf, aligned_px, total_sz, 64u, 32u, 64u, 32u,
                                    OHOS_PIXEL_FMT_YCBCR_420_SP, DIJUN_VPU_HEAP_LEGACY_DMA_HEAP);
        assert(tail->reserved0 == DMTA_V4_FLAG_CACHED_HEAP);

        init_surface_dmta_v4_buffer(-1, buf, aligned_px, total_sz, 64u, 32u, 64u, 32u,
                                    OHOS_PIXEL_FMT_YCBCR_420_SP, DIJUN_VPU_HEAP_SYSTEM_CACHED);
        assert(tail->reserved0 == DMTA_V4_FLAG_CACHED_HEAP);

        init_surface_dmta_v4_buffer(-1, buf, aligned_px, total_sz, 64u, 32u, 64u, 32u,
                                    OHOS_PIXEL_FMT_YCBCR_420_SP, DIJUN_VPU_HEAP_MEMFD);
        assert(tail->reserved0 == DMTA_V4_FLAG_CACHED_HEAP);

        init_surface_dmta_v4_buffer(-1, buf, aligned_px, total_sz, 64u, 32u, 64u, 32u,
                                    OHOS_PIXEL_FMT_YCBCR_420_SP, DIJUN_VPU_HEAP_NONE);
        assert(tail->reserved0 == DMTA_V4_FLAG_CACHED_HEAP);

        free(buf);
    }

    printf("TEST_R8_R9_LANE_C_OMX_DMTA=PASS\n");
    return 0;
}
