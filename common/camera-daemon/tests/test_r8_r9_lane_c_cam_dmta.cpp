/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite: camera-daemon UpsertDmtaKey 3616B 'DMTM' trailer guard.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "dijun_buffer_producer_ipc.cpp"

using namespace OHOS::Camera;

static void fill_trailer(DmtaPage *pg, uint8_t tag)
{
    uint8_t *tr = pg->arena + (kDmtaArenaSize - kDmtaModTrailerSize);
    for (size_t i = 0u; i < kDmtaModTrailerSize; ++i) {
        tr[i] = static_cast<uint8_t>(tag ^ static_cast<uint8_t>(i * 19u + 5u));
    }
    tr[0] = 'M'; tr[1] = 'T'; tr[2] = 'M'; tr[3] = 'D';
}

static void check_trailer(const DmtaPage *pg, uint8_t tag)
{
    const uint8_t *tr = pg->arena + (kDmtaArenaSize - kDmtaModTrailerSize);
    assert(tr[0] == 'M' && tr[1] == 'T' && tr[2] == 'M' && tr[3] == 'D');
    for (size_t i = 4u; i < kDmtaModTrailerSize; ++i) {
        assert(tr[i] == static_cast<uint8_t>(tag ^ static_cast<uint8_t>(i * 19u + 5u)));
    }
}

static void init_dmta(DmtaPage *pg, uint32_t res0)
{
    memset(pg, 0, sizeof(*pg));
    pg->magic = kDmtaMagic;
    pg->version = kDmtaVersion;
    pg->reserved0 = res0;
}

static bool has_key(const DmtaPage *pg, uint32_t key, uint16_t len, uint8_t first_byte)
{
    for (uint32_t i = 0u; i < pg->count && i < kDmtaMaxKeys; ++i) {
        if (pg->entries[i].flags == 1u && pg->entries[i].key == key && pg->entries[i].length == len) {
            return pg->arena[pg->entries[i].offset] == first_byte;
        }
    }
    return false;
}

int main()
{
    static_assert(sizeof(DmtaPage) == 4096u, "DmtaPage must be 4096B");

    DmtaPage pg{};
    uint8_t a[1808], b[1808], c[64], big[1809];
    memset(a, 0x1A, sizeof(a));
    memset(b, 0x2B, sizeof(b));
    memset(c, 0x3C, sizeof(c));
    memset(big, 0x4D, sizeof(big));

    /* T1: HAS_MOD_TRAILER -> 3616B exact fit, +1B rejected, existing entries & trailer intact */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0xC3u);
    assert(EffectiveDmtaArenaSize(&pg) == 3616u);
    assert(UpsertDmtaKey(&pg, 1u, a, 1808u));
    assert(UpsertDmtaKey(&pg, 2u, b, 1808u));
    assert(has_key(&pg, 1u, 1808u, 0x1Au));
    assert(has_key(&pg, 2u, 1808u, 0x2Bu));
    check_trailer(&pg, 0xC3u);

    uint8_t one = 0xFFu;
    const uint32_t seq_before = pg.seq;
    assert(!UpsertDmtaKey(&pg, 3u, &one, 1u));
    assert(pg.seq == seq_before); /* rejected before entering seqlock */
    assert(has_key(&pg, 1u, 1808u, 0x1Au));
    assert(has_key(&pg, 2u, 1808u, 0x2Bu));
    check_trailer(&pg, 0xC3u);

    /* T2: Growing existing key past 3616B returns false and does not mutate page->entries */
    assert(!UpsertDmtaKey(&pg, 2u, big, 1809u));
    assert(has_key(&pg, 1u, 1808u, 0x1Au));
    assert(has_key(&pg, 2u, 1808u, 0x2Bu));
    check_trailer(&pg, 0xC3u);

    /* T3: Len > 3616 with trailer immediately rejected */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0x77u);
    uint8_t huge[3617];
    memset(huge, 0x99, sizeof(huge));
    assert(!UpsertDmtaKey(&pg, 10u, huge, 3617u));
    check_trailer(&pg, 0x77u);

    /* T4: Compaction with dead entry overlapping trailer + uint16 overflow entry */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0x91u);
    pg.count = 3u;
    pg.entries[0] = { 1u, 0u, 16u, 1u };
    memset(pg.arena, 0x55, 16u);
    pg.entries[1] = { 2u, 3610u, 16u, 1u }; /* overlaps DMTM */
    pg.entries[2] = { 3u, 0xFFFEu, 16u, 1u }; /* wraps uint16 */
    pg.arenaUsed = 3680u;
    assert(UpsertDmtaKey(&pg, 2u, c, 64u));
    assert(has_key(&pg, 1u, 16u, 0x55u));
    assert(has_key(&pg, 2u, 64u, 0x3Cu));
    assert(pg.entries[2].flags == 0u);
    check_trailer(&pg, 0x91u);

    /* T5: Without bit 1, full 3680B usable */
    init_dmta(&pg, 1u);
    assert(EffectiveDmtaArenaSize(&pg) == 3680u);
    assert(UpsertDmtaKey(&pg, 1u, a, 1808u));
    assert(UpsertDmtaKey(&pg, 2u, b, 1808u));
    assert(UpsertDmtaKey(&pg, 3u, c, 64u));
    assert(pg.arenaUsed == 3680u);

    /* T6: In-place update clears duplicate entries (earlier tombstone + trailing active/oob) */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0xA5u);
    pg.count = 5u;
    pg.entries[0] = { 7u, 0u, 8u, 2u };      /* tombstone same key */
    pg.entries[1] = { 7u, 8u, 16u, 1u };     /* first active match (in-place) */
    pg.entries[2] = { 9u, 24u, 8u, 1u };     /* unrelated key preserved */
    pg.entries[3] = { 7u, 32u, 16u, 1u };    /* trailing duplicate (would win last-wins!) */
    pg.entries[4] = { 7u, 3610u, 16u, 1u };  /* trailing oob duplicate */
    memset(pg.arena + 8u, 0x11, 16u);
    memset(pg.arena + 24u, 0x22, 8u);
    memset(pg.arena + 32u, 0x33, 16u);
    uint8_t nv[12];
    memset(nv, 0x7Eu, sizeof(nv));
    assert(UpsertDmtaKey(&pg, 7u, nv, 12u));
    uint32_t active7 = 0u;
    uint8_t last_val7 = 0u;
    for (uint32_t i = 0u; i < pg.count; ++i) {
        if (pg.entries[i].key == 7u && pg.entries[i].flags != 0u) {
            active7++;
            last_val7 = pg.arena[pg.entries[i].offset];
        }
    }
    assert(active7 == 1u && last_val7 == 0x7Eu && pg.entries[1].length == 12u);
    assert(pg.entries[0].flags == 0u && pg.entries[3].flags == 0u && pg.entries[4].flags == 0u);
    assert(has_key(&pg, 9u, 8u, 0x22u));
    check_trailer(&pg, 0xA5u);

    /* T7: Compaction drops duplicate entries of target key (prevents last-wins stale & reclaims space) */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0x5Au);
    pg.count = 3u;
    pg.entries[0] = { 5u, 0u, 4u, 1u };       /* first active match (too small for in-place) */
    pg.entries[1] = { 8u, 4u, 16u, 1u };      /* unrelated */
    pg.entries[2] = { 5u, 20u, 2000u, 1u };   /* trailing duplicate same key */
    memset(pg.arena + 4u, 0x44, 16u);
    memset(pg.arena + 20u, 0x55, 2000u);
    uint8_t big5[3600];
    memset(big5, 0x88, sizeof(big5));
    assert(UpsertDmtaKey(&pg, 5u, big5, 3600u)); /* 16 + 3600 == 3616 exact fit after dropping dup */
    assert(pg.entries[0].flags == 1u && pg.entries[0].length == 3600u);
    assert(pg.arena[pg.entries[0].offset] == 0x88u);
    assert(pg.entries[2].flags == 0u && pg.entries[2].length == 0u);
    assert(has_key(&pg, 8u, 16u, 0x44u));
    assert(pg.arenaUsed == 3616u);
    check_trailer(&pg, 0x5Au);

    /* T8: Full 32 slots reuses inactive flags==0 slot; 32 active slots rejects with zero mutation */
    init_dmta(&pg, kDmtaFlagHasModTrailer);
    fill_trailer(&pg, 0x6Du);
    for (uint32_t i = 0u; i < kDmtaMaxKeys; ++i) {
        uint8_t v = static_cast<uint8_t>(i + 1u);
        assert(UpsertDmtaKey(&pg, 100u + i, &v, 1u));
    }
    assert(pg.count == kDmtaMaxKeys);
    DmtaPage snap = pg;
    uint8_t extra = 0xEEu;
    assert(!UpsertDmtaKey(&pg, 999u, &extra, 1u));
    assert(memcmp(&pg, &snap, sizeof(pg)) == 0);
    /* Clear slot 11 -> reuse slot 11 */
    pg.entries[11].flags = 0u;
    assert(UpsertDmtaKey(&pg, 999u, &extra, 1u));
    assert(pg.count == kDmtaMaxKeys);
    assert(pg.entries[11].flags == 1u && pg.entries[11].key == 999u);
    assert(pg.arena[pg.entries[11].offset] == 0xEEu);
    check_trailer(&pg, 0x6Du);

    printf("TEST_R8_R9_LANE_C_CAM_DMTA=PASS\n");
    return 0;
}
