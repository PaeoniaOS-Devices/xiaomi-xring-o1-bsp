/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite: dijun_vpu_hw_dec dmta_dec_upsert_entry 3616B guard.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/vpu_hw_core/dijun_vpu_hw_dec.c"

static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4u); }
static uint32_t get_u32(const uint8_t *p) { uint32_t v = 0u; memcpy(&v, p, 4u); return v; }

static void fill_tr(uint8_t *pg, uint8_t tag)
{
    uint8_t *tr = pg + 4032u;
    for (size_t i = 0u; i < 64u; ++i) tr[i] = (uint8_t)(tag ^ (uint8_t)(i * 17u + 3u));
    tr[0] = 'M'; tr[1] = 'T'; tr[2] = 'M'; tr[3] = 'D';
}

static void check_tr(const uint8_t *pg, uint8_t tag)
{
    const uint8_t *tr = pg + 4032u;
    assert(tr[0] == 'M' && tr[1] == 'T' && tr[2] == 'M' && tr[3] == 'D');
    for (size_t i = 4u; i < 64u; ++i) assert(tr[i] == (uint8_t)(tag ^ (uint8_t)(i * 17u + 3u)));
}

__attribute__((noinline)) static void poison_stack_frame(uint8_t byte_val)
{
    volatile uint8_t junk[8192];
    for (size_t i = 0u; i < sizeof(junk); ++i) junk[i] = byte_val;
    __asm__ volatile("" : : "r"(junk) : "memory");
}

__attribute__((noinline)) static void call_upsert_noinline(uint8_t *pg, uint32_t key,
                                                           const void *val, uint16_t len)
{
    dmta_dec_upsert_entry(pg, key, val, len);
    __asm__ volatile("" : : "r"(pg) : "memory");
}

int main(void)
{
    _Alignas(4096) uint8_t pg[4096];
    uint8_t v1808a[1808], v1808b[1808], v64[64];
    memset(v1808a, 0x21, sizeof(v1808a));
    memset(v1808b, 0x42, sizeof(v1808b));
    memset(v64, 0x63, sizeof(v64));

    /* T1: bit 1 set -> cap 3616B exact fit, +1B rejected, trailer intact */
    memset(pg, 0, sizeof(pg));
    put_u32(pg + 0u, 0x444D5441u);
    put_u32(pg + 4u, 4u);
    put_u32(pg + 24u, (1u << 1));
    fill_tr(pg, 0x5Au);

    dmta_dec_upsert_entry(pg, 10u, v1808a, 1808u);
    dmta_dec_upsert_entry(pg, 11u, v1808b, 1808u);
    assert(get_u32(pg + 16u) == 2u);
    assert(get_u32(pg + 20u) == 3616u);
    check_tr(pg, 0x5Au);

    uint32_t sh = 1088u;
    dmta_dec_upsert_entry(pg, DMTA_KEY_DIJUN_SLICE_H, &sh, 4u);
    assert(get_u32(pg + 16u) == 2u);
    assert(get_u32(pg + 20u) == 3616u);
    check_tr(pg, 0x5Au);

    /* T2: aligned_used overflow near 3616 (used=3613 -> aligned_used=3616) */
    put_u32(pg + 20u, 3613u);
    uint8_t one = 0x77u;
    dmta_dec_upsert_entry(pg, 12u, &one, 1u);
    assert(get_u32(pg + 16u) == 2u);
    check_tr(pg, 0x5Au);

    /* T3: corrupt used > arena_cap (0xFFFFFFFE) rejected cleanly */
    put_u32(pg + 20u, 0xFFFFFFFEu);
    dmta_dec_upsert_entry(pg, 13u, &one, 1u);
    assert(get_u32(pg + 16u) == 2u);
    check_tr(pg, 0x5Au);

    /* T4: corrupt in-place entry overlapping trailer rejected cleanly */
    struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } bad = { 99u, 3614u, 4u, 1u };
    memcpy(pg + 32u + 2u * 12u, &bad, sizeof(bad));
    put_u32(pg + 16u, 3u);
    put_u32(pg + 20u, 3616u);
    dmta_dec_upsert_entry(pg, 99u, &sh, 4u);
    check_tr(pg, 0x5Au);

    /* T5: without bit 1, full 3680B usable */
    memset(pg, 0, sizeof(pg));
    put_u32(pg + 0u, 0x444D5441u);
    put_u32(pg + 4u, 4u);
    put_u32(pg + 24u, 1u);
    dmta_dec_upsert_entry(pg, 1u, v1808a, 1808u);
    dmta_dec_upsert_entry(pg, 2u, v1808b, 1808u);
    dmta_dec_upsert_entry(pg, 3u, v64, 64u);
    assert(get_u32(pg + 16u) == 3u);
    assert(get_u32(pg + 20u) == 3680u);

    /* T6: variable-length key replacement (DynHdr RPU key=6 / CUVA key=5) must reuse slots,
     * compact cleanly within 3616B, leave exactly 1 active entry, and preserve DMTM trailer */
    memset(pg, 0, sizeof(pg));
    put_u32(pg + 0u, 0x444D5441u);
    put_u32(pg + 4u, 4u);
    put_u32(pg + 24u, (1u << 1));
    fill_tr(pg, 0x3Du);
    dmta_dec_upsert_entry(pg, 1u, v64, 16u);
    uint8_t base1600[1600];
    memset(base1600, 0x11, sizeof(base1600));
    dmta_dec_upsert_entry(pg, 2u, base1600, 1600u);
    const uint16_t rpu_lens[] = { 100u, 240u, 64u, 1200u, 1996u, 320u, 1900u, 128u, 1996u };
    uint8_t rpu_buf[2048];
    for (size_t ri = 0u; ri < sizeof(rpu_lens) / sizeof(rpu_lens[0]); ++ri) {
        uint8_t fill = (uint8_t)(0x80u + ri);
        memset(rpu_buf, fill, rpu_lens[ri]);
        dmta_dec_upsert_entry(pg, 6u, rpu_buf, rpu_lens[ri]);
        uint32_t cnt = get_u32(pg + 16u);
        uint32_t used = get_u32(pg + 20u);
        assert(cnt == 3u && used <= 3616u);
        uint32_t hits = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e;
            memcpy(&e, pg + 32u + i * 12u, sizeof(e));
            if (e.flags == 1u && e.key == 6u) {
                hits++;
                assert(e.len == rpu_lens[ri]);
                assert((uint32_t)e.off + (uint32_t)e.len <= 3616u);
                assert(pg[416u + e.off] == fill && pg[416u + e.off + e.len - 1u] == fill);
            }
        }
        assert(hits == 1u);
        check_tr(pg, 0x3Du);
    }

    /* T7: corrupt active entry overlapping 3616B is cleared and replaced when space fits */
    memset(pg, 0, sizeof(pg));
    put_u32(pg + 0u, 0x444D5441u);
    put_u32(pg + 4u, 4u);
    put_u32(pg + 24u, (1u << 1));
    fill_tr(pg, 0x6Bu);
    dmta_dec_upsert_entry(pg, 1u, v64, 16u);
    memcpy(pg + 32u + 1u * 12u, &bad, sizeof(bad));
    put_u32(pg + 16u, 2u);
    put_u32(pg + 20u, 3680u);
    uint32_t new_sh = 1152u;
    dmta_dec_upsert_entry(pg, 99u, &new_sh, 4u);
    assert(get_u32(pg + 16u) == 2u && get_u32(pg + 20u) <= 3616u);
    {
        uint32_t hits = 0u;
        for (uint32_t i = 0u; i < 2u; ++i) {
            struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e;
            memcpy(&e, pg + 32u + i * 12u, sizeof(e));
            if (e.flags == 1u && e.key == 99u) {
                hits++;
                assert((uint32_t)e.off + 4u <= 3616u);
                assert(get_u32(pg + 416u + e.off) == 1152u);
            }
        }
        assert(hits == 1u);
    }
    check_tr(pg, 0x6Bu);

    /* T8: 32 distinct other keys full -> insert fails without mutating existing table or trailer */
    memset(pg, 0, sizeof(pg));
    put_u32(pg + 0u, 0x444D5441u);
    put_u32(pg + 4u, 4u);
    put_u32(pg + 24u, (1u << 1));
    fill_tr(pg, 0x99u);
    for (uint32_t k = 0u; k < 32u; ++k) {
        dmta_dec_upsert_entry(pg, 1000u + k, &k, 4u);
    }
    assert(get_u32(pg + 16u) == 32u);
    uint8_t snap[4096];
    memcpy(snap, pg, sizeof(snap));
    uint32_t extra = 0xDEADBEEFu;
    dmta_dec_upsert_entry(pg, 2000u, &extra, 4u);
    assert(memcmp(pg, snap, sizeof(snap)) == 0);
    check_tr(pg, 0x99u);

    /* T9: compaction with non-4-byte-aligned lengths must zero all alignment padding bytes
     * (no uninitialized stack bytes leaked from scratch[] into shared DMA-BUF), preserving DMTM */
    {
        memset(pg, 0, sizeof(pg));
        memset(pg + 416u, 0xEE, 3616u);
        put_u32(pg + 0u, 0x444D5441u);
        put_u32(pg + 4u, 4u);
        put_u32(pg + 24u, (1u << 1));
        fill_tr(pg, 0xC3u);

        const uint16_t lens[] = { 1u, 2u, 3u, 5u, 7u, 13u };
        uint8_t pat[16];
        for (size_t i = 0u; i < sizeof(lens) / sizeof(lens[0]); ++i) {
            memset(pat, (uint8_t)(0x11u * (i + 1u)), lens[i]);
            dmta_dec_upsert_entry(pg, 10u + (uint32_t)i, pat, lens[i]);
        }
        uint8_t dead[4] = { 0x99u, 0x99u, 0x99u, 0x99u };
        dmta_dec_upsert_entry(pg, 16u, dead, 4u);
        dmta_dec_clear_entry(pg, 16u);
        uint8_t v_old[8];
        memset(v_old, 0x77, sizeof(v_old));
        dmta_dec_upsert_entry(pg, 6u, v_old, 8u);
        /* Force need_compact=1 with non-zero prior bytes in arena padding slots */
        put_u32(pg + 20u, 3615u);

        uint8_t v_new[11];
        memset(v_new, 0x88, sizeof(v_new));
        poison_stack_frame(0xCCu);
        call_upsert_noinline(pg, 6u, v_new, 11u);

        /* Expected compacted offsets: 10->0(1), 11->4(2), 12->8(3), 13->12(5), 14->20(7),
         * 15->28(13), nused=41, aligned_used=44, 6->44(11) reusing cleared slot 6 (cnt=7), used=55. */
        assert(get_u32(pg + 16u) == 7u);
        assert(get_u32(pg + 20u) == 55u);
        uint8_t covered[55];
        memset(covered, 0, sizeof(covered));
        const uint16_t exp_off[] = { 0u, 4u, 8u, 12u, 20u, 28u };
        uint32_t k6_hits = 0u;
        for (uint32_t i = 0u; i < 7u; ++i) {
            struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e;
            memcpy(&e, pg + 32u + i * 12u, sizeof(e));
            if (e.flags == 0u) continue;
            assert(e.flags == 1u);
            assert((uint32_t)e.off + (uint32_t)e.len <= 55u);
            if (e.key >= 10u && e.key < 16u) {
                uint32_t idx = e.key - 10u;
                assert(e.off == exp_off[idx] && e.len == lens[idx]);
                for (uint32_t b = 0u; b < e.len; ++b) {
                    assert(pg[416u + e.off + b] == (uint8_t)(0x11u * (idx + 1u)));
                    covered[e.off + b] = 1u;
                }
            } else {
                assert(e.key == 6u && e.off == 44u && e.len == 11u);
                k6_hits++;
                for (uint32_t b = 0u; b < e.len; ++b) {
                    assert(pg[416u + e.off + b] == 0x88u);
                    covered[e.off + b] = 1u;
                }
            }
        }
        assert(k6_hits == 1u);
        for (size_t b = 0u; b < 44u; ++b) {
            if (!covered[b]) assert(pg[416u + b] == 0x00u);
        }
        check_tr(pg, 0xC3u);

        /* Also verify top-of-arena boundary (3616B and 3680B) alignment padding zeroing */
        uint8_t big2001[2001], big1605[1605], big1671[1671], tail3[3];
        memset(big2001, 0x31, sizeof(big2001));
        memset(big1605, 0x32, sizeof(big1605));
        memset(big1671, 0x33, sizeof(big1671));
        memset(tail3, 0x34, sizeof(tail3));

        memset(pg, 0, sizeof(pg));
        memset(pg + 416u, 0xEE, 3616u);
        put_u32(pg + 0u, 0x444D5441u);
        put_u32(pg + 4u, 4u);
        put_u32(pg + 24u, (1u << 1));
        fill_tr(pg, 0x5Eu);
        dmta_dec_upsert_entry(pg, 20u, big2001, 2001u);
        dmta_dec_upsert_entry(pg, 21u, big1605, 1605u);
        put_u32(pg + 20u, 3615u);
        poison_stack_frame(0xA5u);
        call_upsert_noinline(pg, 22u, tail3, 3u);
        assert(get_u32(pg + 20u) == 3615u);
        for (size_t b = 2001u; b < 2004u; ++b) assert(pg[416u + b] == 0x00u);
        for (size_t b = 3609u; b < 3612u; ++b) assert(pg[416u + b] == 0x00u);
        check_tr(pg, 0x5Eu);

        memset(pg, 0, sizeof(pg));
        memset(pg + 416u, 0xEE, 3680u);
        put_u32(pg + 0u, 0x444D5441u);
        put_u32(pg + 4u, 4u);
        put_u32(pg + 24u, 0u);
        dmta_dec_upsert_entry(pg, 30u, big2001, 2001u);
        dmta_dec_upsert_entry(pg, 31u, big1671, 1671u);
        put_u32(pg + 20u, 3679u);
        poison_stack_frame(0x5Au);
        call_upsert_noinline(pg, 32u, tail3, 3u);
        assert(get_u32(pg + 20u) == 3679u);
        for (size_t b = 2001u; b < 2004u; ++b) assert(pg[416u + b] == 0x00u);
        assert(pg[416u + 3675u] == 0x00u);
    }

    /* T10: in-place update clears both leading (shorter) and trailing duplicate key entries */
    {
        memset(pg, 0, sizeof(pg));
        put_u32(pg + 0u, 0x444D5441u);
        put_u32(pg + 4u, 4u);
        put_u32(pg + 24u, (1u << 1));
        fill_tr(pg, 0x71u);
        struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e0 = { 77u, 0u, 2u, 1u };
        struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e1 = { 77u, 4u, 8u, 1u };
        struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } e2 = { 77u, 12u, 8u, 1u };
        memcpy(pg + 32u + 0u * 12u, &e0, sizeof(e0));
        memcpy(pg + 32u + 1u * 12u, &e1, sizeof(e1));
        memcpy(pg + 32u + 2u * 12u, &e2, sizeof(e2));
        put_u32(pg + 16u, 3u);
        put_u32(pg + 20u, 20u);
        uint8_t v6[6] = { 1u, 2u, 3u, 4u, 5u, 6u };
        dmta_dec_upsert_entry(pg, 77u, v6, 6u);
        memcpy(&e0, pg + 32u + 0u * 12u, sizeof(e0));
        memcpy(&e1, pg + 32u + 1u * 12u, sizeof(e1));
        memcpy(&e2, pg + 32u + 2u * 12u, sizeof(e2));
        assert(e0.flags == 0u && e0.len == 0u);
        assert(e1.flags == 1u && e1.len == 6u && e1.off == 4u && memcmp(pg + 420u, v6, 6u) == 0);
        assert(e2.flags == 0u && e2.len == 0u);
        check_tr(pg, 0x71u);
    }

    printf("TEST_R8_R9_LANE_C_DEC_DMTA=PASS\n");
    return 0;
}
