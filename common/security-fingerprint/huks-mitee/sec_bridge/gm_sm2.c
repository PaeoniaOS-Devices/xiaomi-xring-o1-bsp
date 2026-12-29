/* SPDX-License-Identifier: Apache-2.0
 * gm_sm2.c - Pure C11 zero-dependency SM2 (sm2p256v1) implementation.
 * Constant-time CIOS Montgomery arithmetic (mod p and mod n), Renes-Costello-Batina
 * complete projective formulas for a = -3, constant-time Montgomery ladder scalar
 * multiplication, zero heap allocations, zero global mutable state.
 */
#include "gm_sm2.h"
#include "gm_sm3.h"

#include <string.h>

typedef struct {
    uint64_t d[4];
} u256_t;

typedef struct {
    u256_t x;
    u256_t y;
    u256_t z;
} proj_pt_t;

/* SM2 prime p = 2^256 - 2^224 - 2^96 + 2^64 - 1 */
static const u256_t SM2_P = {{
    0xffffffffffffffffULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
}};
static const uint64_t SM2_P0_INV = 0x0000000000000001ULL;
static const u256_t SM2_P_R = {{
    0x0000000000000001ULL, 0x00000000ffffffffULL,
    0x0000000000000000ULL, 0x0000000100000000ULL
}};
static const u256_t SM2_P_R2 = {{
    0x0000000200000003ULL, 0x00000002ffffffffULL,
    0x0000000100000001ULL, 0x0000000400000002ULL
}};
static const u256_t SM2_P_M2 = {{
    0xfffffffffffffffdULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
}};

/* SM2 order n */
static const u256_t SM2_N = {{
    0x53bbf40939d54123ULL, 0x7203df6b21c6052bULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
}};
static const uint64_t SM2_N0_INV = 0x327f9e8872350975ULL;
static const u256_t SM2_N_R = {{
    0xac440bf6c62abeddULL, 0x8dfc2094de39fad4ULL,
    0x0000000000000000ULL, 0x0000000100000000ULL
}};
static const u256_t SM2_N_R2 = {{
    0x901192af7c114f20ULL, 0x3464504ade6fa2faULL,
    0x620fc84c3affe0d4ULL, 0x1eb5e412a22b3d3bULL
}};
static const u256_t SM2_N_M2 = {{
    0x53bbf40939d54121ULL, 0x7203df6b21c6052bULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
}};

/* Curve parameters in Montgomery form (mod p) */
static const u256_t SM2_B_MONT = {{
    0x90d230632bc0dd42ULL, 0x71cf379ae9b537abULL,
    0x527981505ea51c3cULL, 0x240fe188ba20e2c8ULL
}};
static const u256_t SM2_GX_MONT = {{
    0x61328990f418029eULL, 0x3e7981eddca6c050ULL,
    0xd6a1ed99ac24c3c3ULL, 0x91167a5ee1c13b05ULL
}};
static const u256_t SM2_GY_MONT = {{
    0xc1354e593c2d0dddULL, 0xc1f5e5788d3295faULL,
    0x8d4cfb066e2a48f8ULL, 0x63cd65d481d735bdULL
}};

/* Canonical big-endian curve constants for ZA computation */
static const uint8_t SM2_A_BE[32] = {
    0xffu, 0xffu, 0xffu, 0xfeu, 0xffu, 0xffu, 0xffu, 0xffu,
    0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xfcu
};
static const uint8_t SM2_B_BE[32] = {
    0x28u, 0xe9u, 0xfau, 0x9eu, 0x9du, 0x9fu, 0x5eu, 0x34u,
    0x4du, 0x5au, 0x9eu, 0x4bu, 0xcfu, 0x65u, 0x09u, 0xa7u,
    0xf3u, 0x97u, 0x89u, 0xf5u, 0x15u, 0xabu, 0x8fu, 0x92u,
    0xddu, 0xbcu, 0xbdu, 0x41u, 0x4du, 0x94u, 0x0eu, 0x93u
};
static const uint8_t SM2_GX_BE[32] = {
    0x32u, 0xc4u, 0xaeu, 0x2cu, 0x1fu, 0x19u, 0x81u, 0x19u,
    0x5fu, 0x99u, 0x04u, 0x46u, 0x6au, 0x39u, 0xc9u, 0x94u,
    0x8fu, 0xe3u, 0x0bu, 0xbfu, 0xf2u, 0x66u, 0x0bu, 0xe1u,
    0x71u, 0x5au, 0x45u, 0x89u, 0x33u, 0x4cu, 0x74u, 0xc7u
};
static const uint8_t SM2_GY_BE[32] = {
    0xbcu, 0x37u, 0x36u, 0xa2u, 0xf4u, 0xf6u, 0x77u, 0x9cu,
    0x59u, 0xbdu, 0xceu, 0xe3u, 0x6bu, 0x69u, 0x21u, 0x53u,
    0xd0u, 0xa9u, 0x87u, 0x7cu, 0xc6u, 0x2au, 0x47u, 0x40u,
    0x02u, 0xdfu, 0x32u, 0xe5u, 0x21u, 0x39u, 0xf0u, 0xa0u
};

/* OIDs: id-ecPublicKey (1.2.840.10045.2.1) and sm2p256v1 (1.2.156.10197.1.301) */
static const uint8_t OID_EC_PUBKEY[7] = { 0x2au, 0x86u, 0x48u, 0xceu, 0x3du, 0x02u, 0x01u };
static const uint8_t OID_SM2_CURVE[8] = { 0x2au, 0x81u, 0x1cu, 0xcfu, 0x55u, 0x01u, 0x82u, 0x2du };

static inline uint64_t load_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | ((uint64_t)p[7]);
}

static inline void store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)(v);
}

static void u256_from_be(u256_t *out, const uint8_t in[32])
{
    out->d[3] = load_be64(in + 0u);
    out->d[2] = load_be64(in + 8u);
    out->d[1] = load_be64(in + 16u);
    out->d[0] = load_be64(in + 24u);
}

static void u256_to_be(uint8_t out[32], const u256_t *in)
{
    store_be64(out + 0u,  in->d[3]);
    store_be64(out + 8u,  in->d[2]);
    store_be64(out + 16u, in->d[1]);
    store_be64(out + 24u, in->d[0]);
}

static uint64_t u256_is_zero(const u256_t *a)
{
    uint64_t acc = a->d[0] | a->d[1] | a->d[2] | a->d[3];
    uint64_t nz = (acc | (0ULL - acc)) >> 63;
    return nz ^ 1ULL;
}

static uint64_t u256_add_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
    __uint128_t c = 0;
    for (int i = 0; i < 4; ++i) {
        c += (__uint128_t)a->d[i] + (__uint128_t)b->d[i];
        r->d[i] = (uint64_t)c;
        c >>= 64;
    }
    return (uint64_t)c;
}

static uint64_t u256_sub_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
    uint64_t brw = 0ULL;
    for (int i = 0; i < 4; ++i) {
        uint64_t ai = a->d[i];
        uint64_t bi = b->d[i];
        uint64_t diff = ai - bi - brw;
        uint64_t next_brw = (ai < bi) | ((ai == bi) & brw);
        r->d[i] = diff;
        brw = next_brw;
    }
    return brw;
}

/* Returns 1 if a < b, 0 if a >= b (constant-time). */
static uint64_t u256_lt(const u256_t *a, const u256_t *b)
{
    u256_t tmp;
    return u256_sub_raw(&tmp, a, b);
}

static void u256_cselect(u256_t *r, const u256_t *a, const u256_t *b, uint64_t sel_b)
{
    uint64_t mask = (uint64_t)0ULL - (sel_b & 1ULL);
    for (int i = 0; i < 4; ++i) {
        r->d[i] = (a->d[i] & ~mask) | (b->d[i] & mask);
    }
}

/* Constant-time conditional subtraction: r = (a >= mod) ? (a - mod) : a */
static void mod_reduce_once(u256_t *r, const u256_t *a, const u256_t *mod)
{
    u256_t diff;
    uint64_t brw = u256_sub_raw(&diff, a, mod);
    u256_cselect(r, &diff, a, brw);
}

static void mod_add(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *mod)
{
    u256_t sum, diff;
    uint64_t carry = u256_add_raw(&sum, a, b);
    uint64_t brw = u256_sub_raw(&diff, &sum, mod);
    uint64_t underflow = brw & (carry ^ 1ULL);
    u256_cselect(r, &diff, &sum, underflow);
}

static void mod_sub(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *mod)
{
    u256_t diff, fixed;
    uint64_t brw = u256_sub_raw(&diff, a, b);
    (void)u256_add_raw(&fixed, &diff, mod);
    u256_cselect(r, &diff, &fixed, brw);
}

/* Constant-time CIOS Montgomery multiplication: r = a * b * R^(-1) mod m. */
static void mont_mul(u256_t *r, const u256_t *a, const u256_t *b,
                     const u256_t *mod, uint64_t n0_inv)
{
    uint64_t t[6] = { 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };

    for (int i = 0; i < 4; ++i) {
        __uint128_t c = 0;
        uint64_t ai = a->d[i];
        for (int j = 0; j < 4; ++j) {
            c += (__uint128_t)t[j] + (__uint128_t)ai * (__uint128_t)b->d[j];
            t[j] = (uint64_t)c;
            c >>= 64;
        }
        c += (__uint128_t)t[4];
        t[4] = (uint64_t)c;
        t[5] = (uint64_t)(c >> 64);

        uint64_t m = t[0] * n0_inv;
        c = (__uint128_t)t[0] + (__uint128_t)m * (__uint128_t)mod->d[0];
        c >>= 64;
        for (int j = 1; j < 4; ++j) {
            c += (__uint128_t)t[j] + (__uint128_t)m * (__uint128_t)mod->d[j];
            t[j - 1] = (uint64_t)c;
            c >>= 64;
        }
        c += (__uint128_t)t[4];
        t[3] = (uint64_t)c;
        t[4] = t[5] + (uint64_t)(c >> 64);
        t[5] = 0ULL;
    }

    u256_t low = {{ t[0], t[1], t[2], t[3] }};
    u256_t diff;
    uint64_t brw = u256_sub_raw(&diff, &low, mod);
    uint64_t underflow = brw & (t[4] ^ 1ULL);
    u256_cselect(r, &diff, &low, underflow);
}

/* Constant-time modular exponentiation in Montgomery domain: r = base^exp (all in Mont). */
static void mont_pow(u256_t *r, const u256_t *base_m, const u256_t *exp,
                     const u256_t *mod, uint64_t n0_inv, const u256_t *one_m)
{
    u256_t acc = *one_m;
    u256_t prod;
    for (int i = 255; i >= 0; --i) {
        mont_mul(&acc, &acc, &acc, mod, n0_inv);
        mont_mul(&prod, &acc, base_m, mod, n0_inv);
        uint64_t bit = (exp->d[i >> 6] >> (i & 63)) & 1ULL;
        u256_cselect(&acc, &acc, &prod, bit);
    }
    *r = acc;
}

/* Field F_p wrappers (Montgomery domain) */
static inline void fe_add(u256_t *r, const u256_t *a, const u256_t *b)
{
    mod_add(r, a, b, &SM2_P);
}

static inline void fe_sub(u256_t *r, const u256_t *a, const u256_t *b)
{
    mod_sub(r, a, b, &SM2_P);
}

static inline void fe_mul(u256_t *r, const u256_t *a, const u256_t *b)
{
    mont_mul(r, a, b, &SM2_P, SM2_P0_INV);
}

static inline void fe_sqr(u256_t *r, const u256_t *a)
{
    mont_mul(r, a, a, &SM2_P, SM2_P0_INV);
}

static inline void fe_to_mont(u256_t *r, const u256_t *a)
{
    mont_mul(r, a, &SM2_P_R2, &SM2_P, SM2_P0_INV);
}

static inline void fe_from_mont(u256_t *r, const u256_t *a)
{
    static const u256_t one = {{ 1ULL, 0ULL, 0ULL, 0ULL }};
    mont_mul(r, a, &one, &SM2_P, SM2_P0_INV);
}

static void fe_inv(u256_t *r, const u256_t *a_m)
{
    mont_pow(r, a_m, &SM2_P_M2, &SM2_P, SM2_P0_INV, &SM2_P_R);
}

/* Scalar field F_n wrappers */
static inline void fn_add(u256_t *r, const u256_t *a, const u256_t *b)
{
    mod_add(r, a, b, &SM2_N);
}

static inline void fn_sub(u256_t *r, const u256_t *a, const u256_t *b)
{
    mod_sub(r, a, b, &SM2_N);
}

static inline void fn_to_mont(u256_t *r, const u256_t *a)
{
    mont_mul(r, a, &SM2_N_R2, &SM2_N, SM2_N0_INV);
}

static inline void fn_from_mont(u256_t *r, const u256_t *a)
{
    static const u256_t one = {{ 1ULL, 0ULL, 0ULL, 0ULL }};
    mont_mul(r, a, &one, &SM2_N, SM2_N0_INV);
}

static inline void fn_mul_mont(u256_t *r, const u256_t *a, const u256_t *b)
{
    mont_mul(r, a, b, &SM2_N, SM2_N0_INV);
}

static void fn_inv_mont(u256_t *r, const u256_t *a_m)
{
    mont_pow(r, a_m, &SM2_N_M2, &SM2_N, SM2_N0_INV, &SM2_N_R);
}

/* Projective point utilities (in Montgomery domain, identity = (0 : R : 0)) */
static void pt_set_inf(proj_pt_t *pt)
{
    memset(pt, 0, sizeof(*pt));
    pt->y = SM2_P_R;
}

static void pt_cswap(proj_pt_t *a, proj_pt_t *b, uint64_t swap)
{
    uint64_t mask = (uint64_t)0ULL - (swap & 1ULL);
    for (int i = 0; i < 4; ++i) {
        uint64_t tx = (a->x.d[i] ^ b->x.d[i]) & mask;
        uint64_t ty = (a->y.d[i] ^ b->y.d[i]) & mask;
        uint64_t tz = (a->z.d[i] ^ b->z.d[i]) & mask;
        a->x.d[i] ^= tx; b->x.d[i] ^= tx;
        a->y.d[i] ^= ty; b->y.d[i] ^= ty;
        a->z.d[i] ^= tz; b->z.d[i] ^= tz;
    }
}

/* Renes-Costello-Batina (2015, ePrint 2015/1060) Algorithm 4:
 * Complete projective addition for short Weierstrass curves with a = -3.
 * Exception-free for all pairs including P=O, Q=O, P=Q, and P=-Q. */
static void pt_add_complete(proj_pt_t *r, const proj_pt_t *p, const proj_pt_t *q)
{
    u256_t t0, t1, t2, t3, t4, x3, y3, z3;

    fe_mul(&t0, &p->x, &q->x);
    fe_mul(&t1, &p->y, &q->y);
    fe_mul(&t2, &p->z, &q->z);
    fe_add(&t3, &p->x, &p->y);
    fe_add(&t4, &q->x, &q->y);
    fe_mul(&t3, &t3, &t4);
    fe_add(&t4, &t0, &t1);
    fe_sub(&t3, &t3, &t4);
    fe_add(&t4, &p->y, &p->z);
    fe_add(&x3, &q->y, &q->z);
    fe_mul(&t4, &t4, &x3);
    fe_add(&x3, &t1, &t2);
    fe_sub(&t4, &t4, &x3);
    fe_add(&x3, &p->x, &p->z);
    fe_add(&y3, &q->x, &q->z);
    fe_mul(&x3, &x3, &y3);
    fe_add(&y3, &t0, &t2);
    fe_sub(&y3, &x3, &y3);
    fe_mul(&z3, &SM2_B_MONT, &t2);
    fe_sub(&x3, &y3, &z3);
    fe_add(&z3, &x3, &x3);
    fe_add(&x3, &x3, &z3);
    fe_sub(&z3, &t1, &x3);
    fe_add(&x3, &t1, &x3);
    fe_mul(&y3, &SM2_B_MONT, &y3);
    fe_add(&t1, &t2, &t2);
    fe_add(&t2, &t1, &t2);
    fe_sub(&y3, &y3, &t2);
    fe_sub(&y3, &y3, &t0);
    fe_add(&t1, &y3, &y3);
    fe_add(&y3, &t1, &y3);
    fe_add(&t1, &t0, &t0);
    fe_add(&t0, &t1, &t0);
    fe_sub(&t0, &t0, &t2);
    fe_mul(&t1, &t4, &y3);
    fe_mul(&t2, &t0, &y3);
    fe_mul(&y3, &x3, &z3);
    fe_add(&y3, &y3, &t2);
    fe_mul(&x3, &t3, &x3);
    fe_sub(&x3, &x3, &t1);
    fe_mul(&z3, &t4, &z3);
    fe_mul(&t1, &t3, &t0);
    fe_add(&z3, &z3, &t1);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

/* Renes-Costello-Batina Algorithm 6: exception-free doubling for a = -3. */
static void pt_dbl_complete(proj_pt_t *r, const proj_pt_t *p)
{
    u256_t t0, t1, t2, t3, x3, y3, z3;

    fe_sqr(&t0, &p->x);
    fe_sqr(&t1, &p->y);
    fe_sqr(&t2, &p->z);
    fe_mul(&t3, &p->x, &p->y);
    fe_add(&t3, &t3, &t3);
    fe_mul(&z3, &p->x, &p->z);
    fe_add(&z3, &z3, &z3);
    fe_mul(&y3, &SM2_B_MONT, &t2);
    fe_sub(&y3, &y3, &z3);
    fe_add(&x3, &y3, &y3);
    fe_add(&y3, &x3, &y3);
    fe_sub(&x3, &t1, &y3);
    fe_add(&y3, &t1, &y3);
    fe_mul(&y3, &x3, &y3);
    fe_mul(&x3, &x3, &t3);
    fe_add(&t3, &t2, &t2);
    fe_add(&t2, &t2, &t3);
    fe_mul(&z3, &SM2_B_MONT, &z3);
    fe_sub(&z3, &z3, &t2);
    fe_sub(&z3, &z3, &t0);
    fe_add(&t3, &z3, &z3);
    fe_add(&z3, &z3, &t3);
    fe_add(&t3, &t0, &t0);
    fe_add(&t0, &t3, &t0);
    fe_sub(&t0, &t0, &t2);
    fe_mul(&t0, &t0, &z3);
    fe_add(&y3, &y3, &t0);
    fe_mul(&t0, &p->y, &p->z);
    fe_add(&t0, &t0, &t0);
    fe_mul(&z3, &t0, &z3);
    fe_sub(&x3, &x3, &z3);
    fe_mul(&z3, &t0, &t1);
    fe_add(&z3, &z3, &z3);
    fe_add(&z3, &z3, &z3);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

/* Constant-time Montgomery ladder scalar multiplication: r = k * p */
static void pt_scalarmul_ct(proj_pt_t *r, const u256_t *k, const proj_pt_t *p)
{
    proj_pt_t r0, r1;
    pt_set_inf(&r0);
    r1 = *p;

    for (int i = 255; i >= 0; --i) {
        uint64_t bit = (k->d[i >> 6] >> (i & 63)) & 1ULL;
        pt_cswap(&r0, &r1, bit);
        pt_add_complete(&r1, &r0, &r1);
        pt_dbl_complete(&r0, &r0);
        pt_cswap(&r0, &r1, bit);
    }
    *r = r0;
    gm_secure_zero(&r0, sizeof(r0));
    gm_secure_zero(&r1, sizeof(r1));
}

static int pt_to_affine_be(const proj_pt_t *p, uint8_t x_be[32], uint8_t y_be[32])
{
    if (u256_is_zero(&p->z)) {
        return -1;
    }
    u256_t zinv, xm, ym, x, y;
    fe_inv(&zinv, &p->z);
    fe_mul(&xm, &p->x, &zinv);
    fe_mul(&ym, &p->y, &zinv);
    fe_from_mont(&x, &xm);
    fe_from_mont(&y, &ym);
    u256_to_be(x_be, &x);
    u256_to_be(y_be, &y);
    gm_secure_zero(&zinv, sizeof(zinv));
    gm_secure_zero(&xm, sizeof(xm));
    gm_secure_zero(&ym, sizeof(ym));
    gm_secure_zero(&x, sizeof(x));
    gm_secure_zero(&y, sizeof(y));
    return 0;
}

static bool u256_scalar_in_range_1_to_nm1(const u256_t *s)
{
    return (!u256_is_zero(s)) && (u256_lt(s, &SM2_N) == 1ULL);
}

static bool u256_priv_in_range_1_to_nm2(const u256_t *d)
{
    static const u256_t nm1 = {{
        0x53bbf40939d54122ULL, 0x7203df6b21c6052bULL,
        0xffffffffffffffffULL, 0xfffffffeffffffffULL
    }};
    return (!u256_is_zero(d)) && (u256_lt(d, &nm1) == 1ULL);
}

bool gm_sm2_priv_is_valid(const uint8_t priv[GM_SM2_KEY_BYTES])
{
    if (!priv) {
        return false;
    }
    u256_t d;
    u256_from_be(&d, priv);
    bool ok = u256_priv_in_range_1_to_nm2(&d);
    gm_secure_zero(&d, sizeof(d));
    return ok;
}

bool gm_sm2_point_is_on_curve(const uint8_t x_be[GM_SM2_KEY_BYTES],
                              const uint8_t y_be[GM_SM2_KEY_BYTES])
{
    if (!x_be || !y_be) {
        return false;
    }
    u256_t x, y;
    u256_from_be(&x, x_be);
    u256_from_be(&y, y_be);
    if (u256_lt(&x, &SM2_P) != 1ULL || u256_lt(&y, &SM2_P) != 1ULL) {
        return false;
    }
    u256_t xm, ym, lhs, rhs, x2, x3, three_x;
    fe_to_mont(&xm, &x);
    fe_to_mont(&ym, &y);
    fe_sqr(&lhs, &ym);
    fe_sqr(&x2, &xm);
    fe_mul(&x3, &x2, &xm);
    /* a = -3 => rhs = x^3 - 3x + b */
    fe_add(&three_x, &xm, &xm);
    fe_add(&three_x, &three_x, &xm);
    fe_sub(&rhs, &x3, &three_x);
    fe_add(&rhs, &rhs, &SM2_B_MONT);

    u256_t lhs_n, rhs_n;
    fe_from_mont(&lhs_n, &lhs);
    fe_from_mont(&rhs_n, &rhs);
    uint64_t diff = (lhs_n.d[0] ^ rhs_n.d[0]) | (lhs_n.d[1] ^ rhs_n.d[1]) |
                    (lhs_n.d[2] ^ rhs_n.d[2]) | (lhs_n.d[3] ^ rhs_n.d[3]);
    return diff == 0ULL;
}

static int pt_from_affine_be(proj_pt_t *pt, const uint8_t x_be[32], const uint8_t y_be[32])
{
    if (!gm_sm2_point_is_on_curve(x_be, y_be)) {
        return -1;
    }
    u256_t x, y;
    u256_from_be(&x, x_be);
    u256_from_be(&y, y_be);
    fe_to_mont(&pt->x, &x);
    fe_to_mont(&pt->y, &y);
    pt->z = SM2_P_R;
    return 0;
}

int gm_sm2_pub_from_priv(const uint8_t priv[GM_SM2_KEY_BYTES],
                         uint8_t pub_x[GM_SM2_KEY_BYTES],
                         uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!priv || !pub_x || !pub_y) {
        return -1;
    }
    u256_t d;
    u256_from_be(&d, priv);
    if (!u256_priv_in_range_1_to_nm2(&d)) {
        gm_secure_zero(&d, sizeof(d));
        return -1;
    }
    proj_pt_t g = { SM2_GX_MONT, SM2_GY_MONT, SM2_P_R };
    proj_pt_t pub;
    pt_scalarmul_ct(&pub, &d, &g);
    int rc = pt_to_affine_be(&pub, pub_x, pub_y);
    gm_secure_zero(&d, sizeof(d));
    gm_secure_zero(&pub, sizeof(pub));
    return rc;
}

int gm_sm2_keygen(gm_rand_fn rand_cb, void *rand_ctx,
                  uint8_t priv[GM_SM2_KEY_BYTES],
                  uint8_t pub_x[GM_SM2_KEY_BYTES],
                  uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!rand_cb || !priv || !pub_x || !pub_y) {
        return -1;
    }
    for (int tries = 0; tries < 64; ++tries) {
        if (rand_cb(priv, GM_SM2_KEY_BYTES, rand_ctx) != 0) {
            gm_secure_zero(priv, GM_SM2_KEY_BYTES);
            return -1;
        }
        if (gm_sm2_priv_is_valid(priv)) {
            if (gm_sm2_pub_from_priv(priv, pub_x, pub_y) == 0) {
                return 0;
            }
        }
    }
    gm_secure_zero(priv, GM_SM2_KEY_BYTES);
    return -1;
}

int gm_sm2_compute_za(const uint8_t *id, size_t id_len,
                      const uint8_t pub_x[GM_SM2_KEY_BYTES],
                      const uint8_t pub_y[GM_SM2_KEY_BYTES],
                      uint8_t out_za[32])
{
    if (!pub_x || !pub_y || !out_za) {
        return -1;
    }
    if (!id && id_len > 0u) {
        return -1;
    }
    if (!id && id_len == 0u) {
        id = (const uint8_t *)GM_SM2_DEFAULT_ID;
        id_len = GM_SM2_DEFAULT_ID_LEN;
    }
    if (id_len > 8191u) {
        return -1;
    }
    uint16_t entl = (uint16_t)(id_len * 8u);
    uint8_t entl_be[2] = { (uint8_t)(entl >> 8), (uint8_t)(entl & 0xffu) };

    struct gm_sm3_ctx ctx;
    gm_sm3_init(&ctx);
    gm_sm3_update(&ctx, entl_be, sizeof(entl_be));
    if (id_len > 0u) {
        gm_sm3_update(&ctx, id, id_len);
    }
    gm_sm3_update(&ctx, SM2_A_BE, 32u);
    gm_sm3_update(&ctx, SM2_B_BE, 32u);
    gm_sm3_update(&ctx, SM2_GX_BE, 32u);
    gm_sm3_update(&ctx, SM2_GY_BE, 32u);
    gm_sm3_update(&ctx, pub_x, 32u);
    gm_sm3_update(&ctx, pub_y, 32u);
    gm_sm3_final(&ctx, out_za);
    return 0;
}

int gm_sm2_compute_e(const uint8_t *id, size_t id_len,
                     const uint8_t pub_x[GM_SM2_KEY_BYTES],
                     const uint8_t pub_y[GM_SM2_KEY_BYTES],
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out_e[32])
{
    if (!out_e || (!msg && msg_len > 0u)) {
        return -1;
    }
    uint8_t za[32];
    if (gm_sm2_compute_za(id, id_len, pub_x, pub_y, za) != 0) {
        return -1;
    }
    struct gm_sm3_ctx ctx;
    gm_sm3_init(&ctx);
    gm_sm3_update(&ctx, za, sizeof(za));
    if (msg && msg_len > 0u) {
        gm_sm3_update(&ctx, msg, msg_len);
    }
    gm_sm3_final(&ctx, out_e);
    gm_secure_zero(za, sizeof(za));
    return 0;
}

/* ============================================================================
 * Minimal strict ASN.1 DER helpers (no malloc, overflow-safe)
 * ============================================================================ */

static size_t der_len_size(size_t len)
{
    if (len < 0x80u) return 1u;
    if (len < 0x100u) return 2u;
    if (len < 0x10000u) return 3u;
    return 4u;
}

static size_t der_write_len(uint8_t *out, size_t len)
{
    if (len < 0x80u) {
        out[0] = (uint8_t)len;
        return 1u;
    }
    if (len < 0x100u) {
        out[0] = 0x81u;
        out[1] = (uint8_t)len;
        return 2u;
    }
    if (len < 0x10000u) {
        out[0] = 0x82u;
        out[1] = (uint8_t)(len >> 8);
        out[2] = (uint8_t)(len & 0xffu);
        return 3u;
    }
    out[0] = 0x83u;
    out[1] = (uint8_t)(len >> 16);
    out[2] = (uint8_t)((len >> 8) & 0xffu);
    out[3] = (uint8_t)(len & 0xffu);
    return 4u;
}

static bool der_read_tlv(const uint8_t *buf, size_t len, size_t *pos,
                         uint8_t *out_tag, const uint8_t **out_val, size_t *out_vlen)
{
    size_t p = *pos;
    if (p + 2u > len) return false;
    uint8_t tag = buf[p++];
    uint8_t b1 = buf[p++];
    size_t vlen = 0u;
    if ((b1 & 0x80u) == 0u) {
        vlen = b1;
    } else {
        size_t n = (size_t)(b1 & 0x7fu);
        if (n == 0u || n > 3u || p + n > len) return false;
        if (buf[p] == 0u) return false; /* reject non-minimal DER length */
        for (size_t i = 0u; i < n; ++i) {
            vlen = (vlen << 8) | buf[p++];
        }
        if (vlen < 0x80u) return false;
    }
    if (vlen > len - p) return false;
    *out_tag = tag;
    *out_val = buf + p;
    *out_vlen = vlen;
    *pos = p + vlen;
    return true;
}

static size_t der_uint256_encoded_len(const uint8_t val[32], size_t *out_skip, bool *out_pad0)
{
    size_t skip = 0u;
    while (skip < 31u && val[skip] == 0u) {
        skip++;
    }
    bool pad0 = (val[skip] & 0x80u) != 0u;
    if (out_skip) *out_skip = skip;
    if (out_pad0) *out_pad0 = pad0;
    return 2u + (32u - skip) + (pad0 ? 1u : 0u);
}

static size_t der_write_uint256(uint8_t *out, const uint8_t val[32])
{
    size_t skip = 0u;
    bool pad0 = false;
    (void)der_uint256_encoded_len(val, &skip, &pad0);
    size_t nbytes = 32u - skip;
    size_t vlen = nbytes + (pad0 ? 1u : 0u);
    size_t pos = 0u;
    out[pos++] = 0x02u;
    out[pos++] = (uint8_t)vlen;
    if (pad0) {
        out[pos++] = 0x00u;
    }
    memcpy(out + pos, val + skip, nbytes);
    return pos + nbytes;
}

static bool der_read_uint256(const uint8_t *buf, size_t len, size_t *pos, uint8_t out[32])
{
    uint8_t tag = 0u;
    const uint8_t *val = NULL;
    size_t vlen = 0u;
    if (!der_read_tlv(buf, len, pos, &tag, &val, &vlen) || tag != 0x02u || vlen == 0u) {
        return false;
    }
    if ((val[0] & 0x80u) != 0u) {
        return false; /* negative integer rejected */
    }
    if (vlen > 1u && val[0] == 0x00u) {
        if ((val[1] & 0x80u) == 0u) {
            return false; /* non-minimal leading zero */
        }
        val++;
        vlen--;
    }
    if (vlen == 0u || vlen > 32u) {
        return false;
    }
    memset(out, 0, 32u);
    memcpy(out + (32u - vlen), val, vlen);
    return true;
}

int gm_sm2_sig_raw_to_der(const uint8_t raw64[GM_SM2_SIG_RAW_BYTES],
                          uint8_t *der, size_t der_cap, size_t *der_len)
{
    if (!raw64 || !der || !der_len) {
        return -1;
    }
    size_t r_enc = der_uint256_encoded_len(raw64, NULL, NULL);
    size_t s_enc = der_uint256_encoded_len(raw64 + 32u, NULL, NULL);
    size_t body = r_enc + s_enc;
    size_t total = 1u + der_len_size(body) + body;
    if (total > der_cap) {
        return -1;
    }
    size_t pos = 0u;
    der[pos++] = 0x30u;
    pos += der_write_len(der + pos, body);
    pos += der_write_uint256(der + pos, raw64);
    pos += der_write_uint256(der + pos, raw64 + 32u);
    *der_len = pos;
    return 0;
}

int gm_sm2_sig_der_to_raw(const uint8_t *der, size_t der_len,
                          uint8_t raw64[GM_SM2_SIG_RAW_BYTES])
{
    if (!der || der_len < 8u || !raw64) {
        return -1;
    }
    size_t opos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!der_read_tlv(der, der_len, &opos, &tag, &seq, &seq_len) ||
        tag != 0x30u || opos != der_len) {
        return -1;
    }
    size_t spos = 0u;
    if (!der_read_uint256(seq, seq_len, &spos, raw64) ||
        !der_read_uint256(seq, seq_len, &spos, raw64 + 32u) ||
        spos != seq_len) {
        gm_secure_zero(raw64, GM_SM2_SIG_RAW_BYTES);
        return -1;
    }
    return 0;
}

/* ============================================================================
 * SM2 Sign & Verify (GB/T 32918.2 / 32918.5)
 * ============================================================================ */

int gm_sm2_sign_digest_with_k(const uint8_t priv[GM_SM2_KEY_BYTES],
                              const uint8_t k_be[GM_SM2_KEY_BYTES],
                              const uint8_t digest_e[32],
                              uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES])
{
    if (!priv || !k_be || !digest_e || !sig_raw64) {
        return -1;
    }
    u256_t d, k, e_raw, e_mod;
    u256_from_be(&d, priv);
    u256_from_be(&k, k_be);
    u256_from_be(&e_raw, digest_e);

    if (!u256_priv_in_range_1_to_nm2(&d) || !u256_scalar_in_range_1_to_nm1(&k)) {
        gm_secure_zero(&d, sizeof(d));
        gm_secure_zero(&k, sizeof(k));
        return -1;
    }

    /* (x1, y1) = k * G */
    proj_pt_t g = { SM2_GX_MONT, SM2_GY_MONT, SM2_P_R };
    proj_pt_t kg;
    uint8_t x1_be[32], y1_be[32];
    pt_scalarmul_ct(&kg, &k, &g);
    if (pt_to_affine_be(&kg, x1_be, y1_be) != 0) {
        gm_secure_zero(&d, sizeof(d));
        gm_secure_zero(&k, sizeof(k));
        gm_secure_zero(&kg, sizeof(kg));
        return -1;
    }

    u256_t x1_raw, x1_mod, r, r_plus_k;
    u256_from_be(&x1_raw, x1_be);
    mod_reduce_once(&e_mod, &e_raw, &SM2_N);
    mod_reduce_once(&x1_mod, &x1_raw, &SM2_N);
    fn_add(&r, &e_mod, &x1_mod);
    fn_add(&r_plus_k, &r, &k);

    int rc = -1;
    if (!u256_is_zero(&r) && !u256_is_zero(&r_plus_k)) {
        /* s = (1 + d)^(-1) * (k - r * d) mod n */
        static const u256_t one = {{ 1ULL, 0ULL, 0ULL, 0ULL }};
        u256_t d_plus_1, dp1_m, inv_dp1_m, d_m, r_m, rd_m, rd, k_sub_rd, k_sub_rd_m, s_m, s;
        fn_add(&d_plus_1, &d, &one);
        fn_to_mont(&dp1_m, &d_plus_1);
        fn_inv_mont(&inv_dp1_m, &dp1_m);

        fn_to_mont(&d_m, &d);
        fn_to_mont(&r_m, &r);
        fn_mul_mont(&rd_m, &r_m, &d_m);
        fn_from_mont(&rd, &rd_m);
        fn_sub(&k_sub_rd, &k, &rd);
        fn_to_mont(&k_sub_rd_m, &k_sub_rd);
        fn_mul_mont(&s_m, &inv_dp1_m, &k_sub_rd_m);
        fn_from_mont(&s, &s_m);

        if (!u256_is_zero(&s)) {
            u256_to_be(sig_raw64, &r);
            u256_to_be(sig_raw64 + 32u, &s);
            rc = 0;
        }
        gm_secure_zero(&d_plus_1, sizeof(d_plus_1));
        gm_secure_zero(&dp1_m, sizeof(dp1_m));
        gm_secure_zero(&inv_dp1_m, sizeof(inv_dp1_m));
        gm_secure_zero(&d_m, sizeof(d_m));
        gm_secure_zero(&rd_m, sizeof(rd_m));
        gm_secure_zero(&rd, sizeof(rd));
        gm_secure_zero(&k_sub_rd, sizeof(k_sub_rd));
        gm_secure_zero(&k_sub_rd_m, sizeof(k_sub_rd_m));
        gm_secure_zero(&s_m, sizeof(s_m));
        gm_secure_zero(&s, sizeof(s));
    }

    gm_secure_zero(&d, sizeof(d));
    gm_secure_zero(&k, sizeof(k));
    gm_secure_zero(&kg, sizeof(kg));
    gm_secure_zero(x1_be, sizeof(x1_be));
    gm_secure_zero(y1_be, sizeof(y1_be));
    return rc;
}

int gm_sm2_sign_digest_raw(const uint8_t priv[GM_SM2_KEY_BYTES],
                           const uint8_t digest_e[32],
                           gm_rand_fn rand_cb, void *rand_ctx,
                           uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES])
{
    if (!priv || !digest_e || !rand_cb || !sig_raw64) {
        return -1;
    }
    if (!gm_sm2_priv_is_valid(priv)) {
        return -1;
    }
    uint8_t k_be[GM_SM2_KEY_BYTES];
    for (int tries = 0; tries < 64; ++tries) {
        if (rand_cb(k_be, sizeof(k_be), rand_ctx) != 0) {
            gm_secure_zero(k_be, sizeof(k_be));
            return -1;
        }
        if (gm_sm2_sign_digest_with_k(priv, k_be, digest_e, sig_raw64) == 0) {
            gm_secure_zero(k_be, sizeof(k_be));
            return 0;
        }
    }
    gm_secure_zero(k_be, sizeof(k_be));
    return -1;
}

int gm_sm2_verify_digest_raw(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                             const uint8_t pub_y[GM_SM2_KEY_BYTES],
                             const uint8_t digest_e[32],
                             const uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES])
{
    if (!pub_x || !pub_y || !digest_e || !sig_raw64) {
        return -1;
    }
    proj_pt_t pub_pt;
    if (pt_from_affine_be(&pub_pt, pub_x, pub_y) != 0) {
        return -1;
    }

    u256_t r, s, t;
    u256_from_be(&r, sig_raw64);
    u256_from_be(&s, sig_raw64 + 32u);
    if (!u256_scalar_in_range_1_to_nm1(&r) || !u256_scalar_in_range_1_to_nm1(&s)) {
        return -2;
    }
    fn_add(&t, &r, &s);
    if (u256_is_zero(&t)) {
        return -2;
    }

    proj_pt_t g = { SM2_GX_MONT, SM2_GY_MONT, SM2_P_R };
    proj_pt_t sg, tp, sum_pt;
    pt_scalarmul_ct(&sg, &s, &g);
    pt_scalarmul_ct(&tp, &t, &pub_pt);
    pt_add_complete(&sum_pt, &sg, &tp);

    uint8_t x1_be[32], y1_be[32];
    if (pt_to_affine_be(&sum_pt, x1_be, y1_be) != 0) {
        return -2;
    }

    u256_t e_raw, e_mod, x1_raw, x1_mod, big_r;
    u256_from_be(&e_raw, digest_e);
    u256_from_be(&x1_raw, x1_be);
    mod_reduce_once(&e_mod, &e_raw, &SM2_N);
    mod_reduce_once(&x1_mod, &x1_raw, &SM2_N);
    fn_add(&big_r, &e_mod, &x1_mod);

    uint8_t big_r_be[32];
    u256_to_be(big_r_be, &big_r);
    int eq = gm_ct_memeq(big_r_be, sig_raw64, 32u);
    return eq ? 0 : -2;
}

int gm_sm2_sign_msg_with_k(const uint8_t priv[GM_SM2_KEY_BYTES],
                           const uint8_t pub_x[GM_SM2_KEY_BYTES],
                           const uint8_t pub_y[GM_SM2_KEY_BYTES],
                           const uint8_t *id, size_t id_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t k[GM_SM2_KEY_BYTES],
                           uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES])
{
    uint8_t e[32];
    if (gm_sm2_compute_e(id, id_len, pub_x, pub_y, msg, msg_len, e) != 0) {
        return -1;
    }
    int rc = gm_sm2_sign_digest_with_k(priv, k, e, sig_raw64);
    gm_secure_zero(e, sizeof(e));
    return rc;
}

int gm_sm2_sign_msg_der(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t pub_x[GM_SM2_KEY_BYTES],
                        const uint8_t pub_y[GM_SM2_KEY_BYTES],
                        const uint8_t *id, size_t id_len,
                        const uint8_t *msg, size_t msg_len,
                        gm_rand_fn rand_cb, void *rand_ctx,
                        uint8_t *sig_der, size_t sig_cap, size_t *sig_len)
{
    if (!sig_der || !sig_len) {
        return -1;
    }
    uint8_t e[32];
    uint8_t raw64[GM_SM2_SIG_RAW_BYTES];
    if (gm_sm2_compute_e(id, id_len, pub_x, pub_y, msg, msg_len, e) != 0) {
        return -1;
    }
    int rc = gm_sm2_sign_digest_raw(priv, e, rand_cb, rand_ctx, raw64);
    if (rc == 0) {
        rc = gm_sm2_sig_raw_to_der(raw64, sig_der, sig_cap, sig_len);
    }
    gm_secure_zero(e, sizeof(e));
    gm_secure_zero(raw64, sizeof(raw64));
    return rc;
}

int gm_sm2_verify_digest_auto(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                              const uint8_t pub_y[GM_SM2_KEY_BYTES],
                              const uint8_t digest_e[32],
                              const uint8_t *sig, size_t sig_len)
{
    if (!pub_x || !pub_y || !digest_e || !sig || sig_len == 0u) {
        return -1;
    }
    uint8_t raw64[GM_SM2_SIG_RAW_BYTES];
    if (sig[0] == 0x30u && gm_sm2_sig_der_to_raw(sig, sig_len, raw64) == 0) {
        int rc = gm_sm2_verify_digest_raw(pub_x, pub_y, digest_e, raw64);
        gm_secure_zero(raw64, sizeof(raw64));
        return rc;
    }
    if (sig_len == GM_SM2_SIG_RAW_BYTES) {
        return gm_sm2_verify_digest_raw(pub_x, pub_y, digest_e, sig);
    }
    return -2;
}

int gm_sm2_verify_msg_auto(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                           const uint8_t pub_y[GM_SM2_KEY_BYTES],
                           const uint8_t *id, size_t id_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len)
{
    uint8_t e[32];
    if (gm_sm2_compute_e(id, id_len, pub_x, pub_y, msg, msg_len, e) != 0) {
        return -1;
    }
    int rc = gm_sm2_verify_digest_auto(pub_x, pub_y, e, sig, sig_len);
    gm_secure_zero(e, sizeof(e));
    return rc;
}

/* ============================================================================
 * SM2 Public-Key Encryption / Private-Key Decryption (GB/T 32918.4, C1||C3||C2)
 * ============================================================================ */

static int sm2_kdf_xor_and_c3(const uint8_t x2y2[64],
                              const uint8_t *in, size_t len,
                              uint8_t *out, bool in_is_plain,
                              uint8_t out_c3[32])
{
    if (len == 0u) {
        return -1;
    }
    struct gm_sm3_ctx c3_ctx;
    gm_sm3_init(&c3_ctx);
    gm_sm3_update(&c3_ctx, x2y2, 32u);

    uint8_t t_blk[32];
    uint8_t ct_be[4];
    uint8_t t_or = 0u;
    size_t pos = 0u;
    uint32_t ct = 1u;

    while (pos < len) {
        ct_be[0] = (uint8_t)(ct >> 24);
        ct_be[1] = (uint8_t)(ct >> 16);
        ct_be[2] = (uint8_t)(ct >> 8);
        ct_be[3] = (uint8_t)(ct);

        struct gm_sm3_ctx kctx;
        gm_sm3_init(&kctx);
        gm_sm3_update(&kctx, x2y2, 64u);
        gm_sm3_update(&kctx, ct_be, 4u);
        gm_sm3_final(&kctx, t_blk);

        size_t take = len - pos;
        if (take > 32u) {
            take = 32u;
        }
        for (size_t i = 0u; i < take; ++i) {
            t_or |= t_blk[i];
            out[pos + i] = (uint8_t)(in[pos + i] ^ t_blk[i]);
        }
        gm_sm3_update(&c3_ctx, in_is_plain ? (in + pos) : (out + pos), take);
        pos += take;
        ct++;
    }

    gm_sm3_update(&c3_ctx, x2y2 + 32u, 32u);
    gm_sm3_final(&c3_ctx, out_c3);
    gm_secure_zero(t_blk, sizeof(t_blk));

    if (t_or == 0u) {
        gm_secure_zero(out, len);
        gm_secure_zero(out_c3, 32u);
        return -1;
    }
    return 0;
}

int gm_sm2_encrypt_c1c3c2_with_k(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                                 const uint8_t pub_y[GM_SM2_KEY_BYTES],
                                 const uint8_t k_be[GM_SM2_KEY_BYTES],
                                 const uint8_t *plain, size_t plain_len,
                                 uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!pub_x || !pub_y || !k_be || !plain || plain_len == 0u || !out || !out_len) {
        return -1;
    }
    if (plain_len > ((size_t)-1) - 97u || out_cap < 97u + plain_len) {
        return -1;
    }
    proj_pt_t pub_pt;
    if (pt_from_affine_be(&pub_pt, pub_x, pub_y) != 0) {
        return -1;
    }
    u256_t k;
    u256_from_be(&k, k_be);
    if (!u256_scalar_in_range_1_to_nm1(&k)) {
        gm_secure_zero(&k, sizeof(k));
        return -1;
    }

    proj_pt_t g = { SM2_GX_MONT, SM2_GY_MONT, SM2_P_R };
    proj_pt_t c1_pt, kp_pt;
    pt_scalarmul_ct(&c1_pt, &k, &g);
    pt_scalarmul_ct(&kp_pt, &k, &pub_pt);
    gm_secure_zero(&k, sizeof(k));

    uint8_t x1y1[64], x2y2[64];
    int rc = -1;
    if (pt_to_affine_be(&c1_pt, x1y1, x1y1 + 32u) == 0 &&
        pt_to_affine_be(&kp_pt, x2y2, x2y2 + 32u) == 0) {
        out[0] = 0x04u;
        memcpy(out + 1u, x1y1, 64u);
        if (sm2_kdf_xor_and_c3(x2y2, plain, plain_len, out + 97u, true, out + 65u) == 0) {
            *out_len = 97u + plain_len;
            rc = 0;
        }
    }
    gm_secure_zero(&c1_pt, sizeof(c1_pt));
    gm_secure_zero(&kp_pt, sizeof(kp_pt));
    gm_secure_zero(x1y1, sizeof(x1y1));
    gm_secure_zero(x2y2, sizeof(x2y2));
    if (rc != 0) {
        gm_secure_zero(out, 97u + plain_len);
    }
    return rc;
}

int gm_sm2_encrypt_c1c3c2(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                          const uint8_t pub_y[GM_SM2_KEY_BYTES],
                          gm_rand_fn rand_cb, void *rand_ctx,
                          const uint8_t *plain, size_t plain_len,
                          uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!pub_x || !pub_y || !rand_cb || !plain || plain_len == 0u || !out || !out_len) {
        return -1;
    }
    if (!gm_sm2_point_is_on_curve(pub_x, pub_y)) {
        return -1;
    }
    uint8_t k_be[GM_SM2_KEY_BYTES];
    for (int tries = 0; tries < 64; ++tries) {
        if (rand_cb(k_be, sizeof(k_be), rand_ctx) != 0) {
            gm_secure_zero(k_be, sizeof(k_be));
            return -1;
        }
        if (gm_sm2_encrypt_c1c3c2_with_k(pub_x, pub_y, k_be, plain, plain_len,
                                         out, out_cap, out_len) == 0) {
            gm_secure_zero(k_be, sizeof(k_be));
            return 0;
        }
    }
    gm_secure_zero(k_be, sizeof(k_be));
    return -1;
}

static int sm2_decrypt_parts(const uint8_t priv[GM_SM2_KEY_BYTES],
                             const uint8_t c1_x[32], const uint8_t c1_y[32],
                             const uint8_t c3[32],
                             const uint8_t *c2, size_t c2_len,
                             uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    if (!priv || !c1_x || !c1_y || !c3 || !c2 || c2_len == 0u || !plain || !plain_len) {
        return -1;
    }
    if (c2_len > plain_cap) {
        return -1;
    }
    u256_t d;
    u256_from_be(&d, priv);
    if (!u256_priv_in_range_1_to_nm2(&d)) {
        gm_secure_zero(&d, sizeof(d));
        return -1;
    }
    proj_pt_t c1_pt;
    if (pt_from_affine_be(&c1_pt, c1_x, c1_y) != 0) {
        gm_secure_zero(&d, sizeof(d));
        return -1;
    }

    proj_pt_t s_pt;
    pt_scalarmul_ct(&s_pt, &d, &c1_pt);
    gm_secure_zero(&d, sizeof(d));

    uint8_t x2y2[64], u_c3[32];
    int rc = -1;
    if (pt_to_affine_be(&s_pt, x2y2, x2y2 + 32u) == 0 &&
        sm2_kdf_xor_and_c3(x2y2, c2, c2_len, plain, false, u_c3) == 0) {
        if (gm_ct_memeq(u_c3, c3, 32u)) {
            *plain_len = c2_len;
            rc = 0;
        } else {
            gm_secure_zero(plain, c2_len);
            rc = -2;
        }
    } else {
        gm_secure_zero(plain, c2_len);
    }

    gm_secure_zero(&s_pt, sizeof(s_pt));
    gm_secure_zero(x2y2, sizeof(x2y2));
    gm_secure_zero(u_c3, sizeof(u_c3));
    return rc;
}

int gm_sm2_decrypt_c1c3c2(const uint8_t priv[GM_SM2_KEY_BYTES],
                          const uint8_t *ct, size_t ct_len,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    if (!ct || ct_len <= 97u || ct[0] != 0x04u) {
        return -1;
    }
    return sm2_decrypt_parts(priv, ct + 1u, ct + 33u, ct + 65u,
                             ct + 97u, ct_len - 97u, plain, plain_cap, plain_len);
}

/* 3-byte DER length encoding ceiling: max outer SEQUENCE header (5B) +
 * max x (35B) + max y (35B) + C3 (34B) + max C2 header (5B) = 114B overhead. */
#define GM_SM2_DER_MAX_LEN     0xffffffu
#define GM_SM2_DER_MAX_C2_LEN  (GM_SM2_DER_MAX_LEN - 114u)

int gm_sm2_ct_c1c3c2_to_der(const uint8_t *raw_ct, size_t raw_len,
                            uint8_t *der, size_t der_cap, size_t *der_len)
{
    if (!raw_ct || raw_len <= 97u || raw_ct[0] != 0x04u || !der || !der_len) {
        return -1;
    }
    const uint8_t *c1_x = raw_ct + 1u;
    const uint8_t *c1_y = raw_ct + 33u;
    const uint8_t *c3   = raw_ct + 65u;
    const uint8_t *c2   = raw_ct + 97u;
    size_t c2_len       = raw_len - 97u;
    if (c2_len > GM_SM2_DER_MAX_C2_LEN) {
        return -1;
    }

    size_t x_enc  = der_uint256_encoded_len(c1_x, NULL, NULL);
    size_t y_enc  = der_uint256_encoded_len(c1_y, NULL, NULL);
    size_t c3_enc = 2u + 32u;
    size_t c2_enc = 1u + der_len_size(c2_len) + c2_len;
    if (x_enc > GM_SM2_DER_MAX_LEN - y_enc ||
        x_enc + y_enc > GM_SM2_DER_MAX_LEN - c3_enc ||
        x_enc + y_enc + c3_enc > GM_SM2_DER_MAX_LEN - c2_enc) {
        return -1;
    }
    size_t body = x_enc + y_enc + c3_enc + c2_enc;
    if (body > GM_SM2_DER_MAX_LEN) {
        return -1;
    }
    size_t total = 1u + der_len_size(body) + body;
    if (total > GM_SM2_DER_MAX_LEN || total > der_cap) {
        return -1;
    }

    size_t pos = 0u;
    der[pos++] = 0x30u;
    pos += der_write_len(der + pos, body);
    pos += der_write_uint256(der + pos, c1_x);
    pos += der_write_uint256(der + pos, c1_y);
    der[pos++] = 0x04u;
    der[pos++] = 32u;
    memcpy(der + pos, c3, 32u);
    pos += 32u;
    der[pos++] = 0x04u;
    pos += der_write_len(der + pos, c2_len);
    memcpy(der + pos, c2, c2_len);
    pos += c2_len;
    *der_len = pos;
    return 0;
}

static bool parse_sm2_der_ct_views(const uint8_t *der, size_t der_len,
                                   uint8_t c1_x[32], uint8_t c1_y[32],
                                   const uint8_t **out_c3,
                                   const uint8_t **out_c2, size_t *out_c2_len)
{
    if (!der || der_len < 40u || der[0] != 0x30u) {
        return false;
    }
    size_t opos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!der_read_tlv(der, der_len, &opos, &tag, &seq, &seq_len) ||
        tag != 0x30u || opos != der_len) {
        return false;
    }
    size_t spos = 0u;
    if (!der_read_uint256(seq, seq_len, &spos, c1_x) ||
        !der_read_uint256(seq, seq_len, &spos, c1_y)) {
        return false;
    }
    const uint8_t *c3_ptr = NULL;
    size_t c3_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &c3_ptr, &c3_len) ||
        tag != 0x04u || c3_len != 32u) {
        return false;
    }
    const uint8_t *c2_ptr = NULL;
    size_t c2_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &c2_ptr, &c2_len) ||
        tag != 0x04u || c2_len == 0u || spos != seq_len) {
        return false;
    }
    *out_c3 = c3_ptr;
    *out_c2 = c2_ptr;
    *out_c2_len = c2_len;
    return true;
}

int gm_sm2_ct_der_to_c1c3c2(const uint8_t *der, size_t der_len,
                            uint8_t *raw_ct, size_t raw_cap, size_t *raw_len)
{
    if (!der || !raw_ct || !raw_len) {
        return -1;
    }
    uint8_t c1_x[32], c1_y[32];
    const uint8_t *c3 = NULL, *c2 = NULL;
    size_t c2_len = 0u;
    if (!parse_sm2_der_ct_views(der, der_len, c1_x, c1_y, &c3, &c2, &c2_len)) {
        return -1;
    }
    if (c2_len > ((size_t)-1) - 97u || 97u + c2_len > raw_cap) {
        return -1;
    }
    raw_ct[0] = 0x04u;
    memcpy(raw_ct + 1u, c1_x, 32u);
    memcpy(raw_ct + 33u, c1_y, 32u);
    memcpy(raw_ct + 65u, c3, 32u);
    memcpy(raw_ct + 97u, c2, c2_len);
    *raw_len = 97u + c2_len;
    return 0;
}

int gm_sm2_encrypt_der(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                       const uint8_t pub_y[GM_SM2_KEY_BYTES],
                       gm_rand_fn rand_cb, void *rand_ctx,
                       const uint8_t *plain, size_t plain_len,
                       uint8_t *out_der, size_t out_cap, size_t *out_len)
{
    if (!pub_x || !pub_y || !rand_cb || !plain || plain_len == 0u || !out_der || !out_len) {
        return -1;
    }
    if (plain_len > GM_SM2_DER_MAX_C2_LEN) {
        return -1;
    }
    proj_pt_t pub_pt;
    if (pt_from_affine_be(&pub_pt, pub_x, pub_y) != 0) {
        return -1;
    }

    uint8_t k_be[GM_SM2_KEY_BYTES];
    uint8_t x1y1[64], x2y2[64], c3[32];
    proj_pt_t g = { SM2_GX_MONT, SM2_GY_MONT, SM2_P_R };

    for (int tries = 0; tries < 64; ++tries) {
        if (rand_cb(k_be, sizeof(k_be), rand_ctx) != 0) {
            gm_secure_zero(k_be, sizeof(k_be));
            return -1;
        }
        u256_t k;
        u256_from_be(&k, k_be);
        if (!u256_scalar_in_range_1_to_nm1(&k)) {
            gm_secure_zero(&k, sizeof(k));
            continue;
        }
        proj_pt_t c1_pt, kp_pt;
        pt_scalarmul_ct(&c1_pt, &k, &g);
        pt_scalarmul_ct(&kp_pt, &k, &pub_pt);
        gm_secure_zero(&k, sizeof(k));

        bool pts_ok = (pt_to_affine_be(&c1_pt, x1y1, x1y1 + 32u) == 0) &&
                      (pt_to_affine_be(&kp_pt, x2y2, x2y2 + 32u) == 0);
        gm_secure_zero(&c1_pt, sizeof(c1_pt));
        gm_secure_zero(&kp_pt, sizeof(kp_pt));
        if (!pts_ok) {
            continue;
        }

        size_t x_enc  = der_uint256_encoded_len(x1y1, NULL, NULL);
        size_t y_enc  = der_uint256_encoded_len(x1y1 + 32u, NULL, NULL);
        size_t c3_enc = 2u + 32u;
        size_t c2_enc = 1u + der_len_size(plain_len) + plain_len;
        if (x_enc > GM_SM2_DER_MAX_LEN - y_enc ||
            x_enc + y_enc > GM_SM2_DER_MAX_LEN - c3_enc ||
            x_enc + y_enc + c3_enc > GM_SM2_DER_MAX_LEN - c2_enc) {
            gm_secure_zero(k_be, sizeof(k_be));
            gm_secure_zero(x1y1, sizeof(x1y1));
            gm_secure_zero(x2y2, sizeof(x2y2));
            return -1;
        }
        size_t body = x_enc + y_enc + c3_enc + c2_enc;
        size_t total = 1u + der_len_size(body) + body;
        if (body > GM_SM2_DER_MAX_LEN || total > GM_SM2_DER_MAX_LEN || total > out_cap) {
            gm_secure_zero(k_be, sizeof(k_be));
            gm_secure_zero(x1y1, sizeof(x1y1));
            gm_secure_zero(x2y2, sizeof(x2y2));
            return -1;
        }

        size_t c2_off = total - plain_len;
        if (sm2_kdf_xor_and_c3(x2y2, plain, plain_len, out_der + c2_off, true, c3) != 0) {
            continue;
        }
        size_t pos = 0u;
        out_der[pos++] = 0x30u;
        pos += der_write_len(out_der + pos, body);
        pos += der_write_uint256(out_der + pos, x1y1);
        pos += der_write_uint256(out_der + pos, x1y1 + 32u);
        out_der[pos++] = 0x04u;
        out_der[pos++] = 32u;
        memcpy(out_der + pos, c3, 32u);
        pos += 32u;
        out_der[pos++] = 0x04u;
        pos += der_write_len(out_der + pos, plain_len);
        /* C2 is already written at out_der + c2_off (== pos) */
        *out_len = total;

        gm_secure_zero(k_be, sizeof(k_be));
        gm_secure_zero(x1y1, sizeof(x1y1));
        gm_secure_zero(x2y2, sizeof(x2y2));
        gm_secure_zero(c3, sizeof(c3));
        return 0;
    }

    gm_secure_zero(k_be, sizeof(k_be));
    gm_secure_zero(x1y1, sizeof(x1y1));
    gm_secure_zero(x2y2, sizeof(x2y2));
    gm_secure_zero(c3, sizeof(c3));
    return -1;
}

int gm_sm2_decrypt_der(const uint8_t priv[GM_SM2_KEY_BYTES],
                       const uint8_t *der_ct, size_t der_len,
                       uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    uint8_t c1_x[32], c1_y[32];
    const uint8_t *c3 = NULL, *c2 = NULL;
    size_t c2_len = 0u;
    if (!parse_sm2_der_ct_views(der_ct, der_len, c1_x, c1_y, &c3, &c2, &c2_len)) {
        return -1;
    }
    return sm2_decrypt_parts(priv, c1_x, c1_y, c3, c2, c2_len, plain, plain_cap, plain_len);
}

int gm_sm2_decrypt_auto(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    if (!ct || ct_len == 0u) {
        return -1;
    }
    if (ct[0] == 0x30u) {
        return gm_sm2_decrypt_der(priv, ct, ct_len, plain, plain_cap, plain_len);
    }
    if (ct[0] == 0x04u) {
        return gm_sm2_decrypt_c1c3c2(priv, ct, ct_len, plain, plain_cap, plain_len);
    }
    return -1;
}

/* ============================================================================
 * SM2 Key Material Codecs (HksKeyMaterialEcc, SPKI DER, PKCS#8 / SEC1 DER)
 * ============================================================================ */

struct gm_hks_ecc_mat_hdr {
    uint32_t keyAlg;
    uint32_t keySize;
    uint32_t xSize;
    uint32_t ySize;
    uint32_t zSize;
} __attribute__((packed));

int gm_sm2_encode_spki(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                       const uint8_t pub_y[GM_SM2_KEY_BYTES],
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!pub_x || !pub_y || !out || !out_len || out_cap < GM_SM2_SPKI_DER_BYTES) {
        return -1;
    }
    if (!gm_sm2_point_is_on_curve(pub_x, pub_y)) {
        return -1;
    }
    static const uint8_t k_prefix[27] = {
        0x30u, 0x59u,
        0x30u, 0x13u,
        0x06u, 0x07u, 0x2au, 0x86u, 0x48u, 0xceu, 0x3du, 0x02u, 0x01u,
        0x06u, 0x08u, 0x2au, 0x81u, 0x1cu, 0xcfu, 0x55u, 0x01u, 0x82u, 0x2du,
        0x03u, 0x42u, 0x00u, 0x04u
    };
    memcpy(out, k_prefix, sizeof(k_prefix));
    memcpy(out + sizeof(k_prefix), pub_x, 32u);
    memcpy(out + sizeof(k_prefix) + 32u, pub_y, 32u);
    *out_len = GM_SM2_SPKI_DER_BYTES;
    return 0;
}

int gm_sm2_decode_spki(const uint8_t *der, size_t der_len,
                       uint8_t pub_x[GM_SM2_KEY_BYTES],
                       uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!der || !pub_x || !pub_y || der_len < 32u || der[0] != 0x30u) {
        return -1;
    }
    size_t opos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!der_read_tlv(der, der_len, &opos, &tag, &seq, &seq_len) ||
        tag != 0x30u || opos != der_len) {
        return -1;
    }
    size_t spos = 0u;
    const uint8_t *alg = NULL;
    size_t alg_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &alg, &alg_len) || tag != 0x30u) {
        return -1;
    }
    size_t apos = 0u;
    const uint8_t *o1 = NULL, *o2 = NULL;
    size_t o1_len = 0u, o2_len = 0u;
    if (!der_read_tlv(alg, alg_len, &apos, &tag, &o1, &o1_len) ||
        tag != 0x06u || o1_len != sizeof(OID_EC_PUBKEY) ||
        memcmp(o1, OID_EC_PUBKEY, sizeof(OID_EC_PUBKEY)) != 0) {
        return -1;
    }
    if (!der_read_tlv(alg, alg_len, &apos, &tag, &o2, &o2_len) ||
        tag != 0x06u || o2_len != sizeof(OID_SM2_CURVE) ||
        memcmp(o2, OID_SM2_CURVE, sizeof(OID_SM2_CURVE)) != 0 || apos != alg_len) {
        return -1;
    }
    const uint8_t *bs = NULL;
    size_t bs_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &bs, &bs_len) ||
        tag != 0x03u || bs_len != 66u || bs[0] != 0x00u || bs[1] != 0x04u ||
        spos != seq_len) {
        return -1;
    }
    if (!gm_sm2_point_is_on_curve(bs + 2u, bs + 34u)) {
        return -1;
    }
    memcpy(pub_x, bs + 2u, 32u);
    memcpy(pub_y, bs + 34u, 32u);
    return 0;
}

int gm_sm2_encode_pkcs8(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t pub_x[GM_SM2_KEY_BYTES],
                        const uint8_t pub_y[GM_SM2_KEY_BYTES],
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!priv || !pub_x || !pub_y || !out || !out_len) {
        return -1;
    }
    if (!gm_sm2_priv_is_valid(priv) || !gm_sm2_point_is_on_curve(pub_x, pub_y)) {
        return -1;
    }
    /* PKCS#8 PrivateKeyInfo containing SEC1 ECPrivateKey with [1] publicKey:
     * Inner SEC1: 30 6b  02 01 01  04 20 <priv:32>  a1 44 03 42 00 04 <x:32> <y:32>  (109 bytes)
     * Outer PKCS#8: 30 81 87  02 01 00  30 13 <OIDs>  04 6d <inner:109>  (138 bytes total) */
    if (out_cap < 138u) {
        return -1;
    }
    static const uint8_t k_outer_hdr[29] = {
        0x30u, 0x81u, 0x87u,
        0x02u, 0x01u, 0x00u,
        0x30u, 0x13u,
        0x06u, 0x07u, 0x2au, 0x86u, 0x48u, 0xceu, 0x3du, 0x02u, 0x01u,
        0x06u, 0x08u, 0x2au, 0x81u, 0x1cu, 0xcfu, 0x55u, 0x01u, 0x82u, 0x2du,
        0x04u, 0x6du
    };
    static const uint8_t k_sec1_hdr[7] = {
        0x30u, 0x6bu, 0x02u, 0x01u, 0x01u, 0x04u, 0x20u
    };
    static const uint8_t k_pub_hdr[6] = {
        0xa1u, 0x44u, 0x03u, 0x42u, 0x00u, 0x04u
    };
    size_t pos = 0u;
    memcpy(out + pos, k_outer_hdr, sizeof(k_outer_hdr)); pos += sizeof(k_outer_hdr);
    memcpy(out + pos, k_sec1_hdr, sizeof(k_sec1_hdr));   pos += sizeof(k_sec1_hdr);
    memcpy(out + pos, priv, 32u);                        pos += 32u;
    memcpy(out + pos, k_pub_hdr, sizeof(k_pub_hdr));     pos += sizeof(k_pub_hdr);
    memcpy(out + pos, pub_x, 32u);                       pos += 32u;
    memcpy(out + pos, pub_y, 32u);                       pos += 32u;
    *out_len = pos;
    return 0;
}

static int decode_sec1_sm2_inner(const uint8_t *sec1, size_t sec1_len, bool require_curve_oid,
                                 uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32])
{
    size_t opos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!der_read_tlv(sec1, sec1_len, &opos, &tag, &seq, &seq_len) ||
        tag != 0x30u || opos != sec1_len) {
        return -1;
    }
    size_t spos = 0u;
    const uint8_t *ver = NULL, *pk = NULL;
    size_t ver_len = 0u, pk_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &ver, &ver_len) ||
        tag != 0x02u || ver_len != 1u || ver[0] != 1u) {
        return -1;
    }
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &pk, &pk_len) ||
        tag != 0x04u || pk_len == 0u || pk_len > 32u) {
        return -1;
    }

    bool saw_oid = false;
    const uint8_t *emb_pub = NULL;
    if (spos < seq_len && seq[spos] == 0xa0u) {
        const uint8_t *c0 = NULL;
        size_t c0_len = 0u;
        if (!der_read_tlv(seq, seq_len, &spos, &tag, &c0, &c0_len)) return -1;
        size_t c0p = 0u;
        const uint8_t *oid = NULL;
        size_t oid_len = 0u;
        if (!der_read_tlv(c0, c0_len, &c0p, &tag, &oid, &oid_len) ||
            tag != 0x06u || oid_len != sizeof(OID_SM2_CURVE) ||
            memcmp(oid, OID_SM2_CURVE, sizeof(OID_SM2_CURVE)) != 0 || c0p != c0_len) {
            return -1;
        }
        saw_oid = true;
    }
    if (require_curve_oid && !saw_oid) {
        return -1;
    }
    if (spos < seq_len && seq[spos] == 0xa1u) {
        const uint8_t *c1 = NULL;
        size_t c1_len = 0u;
        if (!der_read_tlv(seq, seq_len, &spos, &tag, &c1, &c1_len)) return -1;
        size_t c1p = 0u;
        const uint8_t *bs = NULL;
        size_t bs_len = 0u;
        if (!der_read_tlv(c1, c1_len, &c1p, &tag, &bs, &bs_len) ||
            tag != 0x03u || bs_len != 66u || bs[0] != 0x00u || bs[1] != 0x04u ||
            c1p != c1_len) {
            return -1;
        }
        emb_pub = bs + 2u;
    }
    if (spos != seq_len) {
        return -1;
    }

    uint8_t d_tmp[32], x_tmp[32], y_tmp[32];
    memset(d_tmp, 0, sizeof(d_tmp));
    memcpy(d_tmp + (32u - pk_len), pk, pk_len);
    if (gm_sm2_pub_from_priv(d_tmp, x_tmp, y_tmp) != 0) {
        gm_secure_zero(d_tmp, sizeof(d_tmp));
        return -1;
    }
    if (emb_pub && (!gm_ct_memeq(x_tmp, emb_pub, 32u) || !gm_ct_memeq(y_tmp, emb_pub + 32u, 32u))) {
        gm_secure_zero(d_tmp, sizeof(d_tmp));
        gm_secure_zero(x_tmp, sizeof(x_tmp));
        gm_secure_zero(y_tmp, sizeof(y_tmp));
        return -1;
    }
    memcpy(priv, d_tmp, 32u);
    memcpy(pub_x, x_tmp, 32u);
    memcpy(pub_y, y_tmp, 32u);
    gm_secure_zero(d_tmp, sizeof(d_tmp));
    gm_secure_zero(x_tmp, sizeof(x_tmp));
    gm_secure_zero(y_tmp, sizeof(y_tmp));
    return 0;
}

int gm_sm2_decode_pkcs8(const uint8_t *der, size_t der_len,
                        uint8_t priv[GM_SM2_KEY_BYTES],
                        uint8_t pub_x[GM_SM2_KEY_BYTES],
                        uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!der || !priv || !pub_x || !pub_y || der_len < 32u || der[0] != 0x30u) {
        return -1;
    }
    /* First try standalone SEC1 ECPrivateKey with explicit sm2p256v1 OID */
    if (decode_sec1_sm2_inner(der, der_len, true, priv, pub_x, pub_y) == 0) {
        return 0;
    }

    /* Try PKCS#8 PrivateKeyInfo (v0) */
    size_t opos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!der_read_tlv(der, der_len, &opos, &tag, &seq, &seq_len) ||
        tag != 0x30u || opos != der_len) {
        return -1;
    }
    size_t spos = 0u;
    const uint8_t *ver = NULL, *alg = NULL, *pk_oct = NULL;
    size_t ver_len = 0u, alg_len = 0u, pk_oct_len = 0u;
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &ver, &ver_len) ||
        tag != 0x02u || ver_len != 1u || ver[0] != 0u) {
        return -1;
    }
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &alg, &alg_len) || tag != 0x30u) {
        return -1;
    }
    size_t apos = 0u;
    const uint8_t *o1 = NULL, *o2 = NULL;
    size_t o1_len = 0u, o2_len = 0u;
    if (!der_read_tlv(alg, alg_len, &apos, &tag, &o1, &o1_len) ||
        tag != 0x06u || o1_len != sizeof(OID_EC_PUBKEY) ||
        memcmp(o1, OID_EC_PUBKEY, sizeof(OID_EC_PUBKEY)) != 0) {
        return -1;
    }
    if (!der_read_tlv(alg, alg_len, &apos, &tag, &o2, &o2_len) ||
        tag != 0x06u || o2_len != sizeof(OID_SM2_CURVE) ||
        memcmp(o2, OID_SM2_CURVE, sizeof(OID_SM2_CURVE)) != 0 || apos != alg_len) {
        return -1;
    }
    if (!der_read_tlv(seq, seq_len, &spos, &tag, &pk_oct, &pk_oct_len) ||
        tag != 0x04u || spos != seq_len) {
        return -1;
    }
    return decode_sec1_sm2_inner(pk_oct, pk_oct_len, false, priv, pub_x, pub_y);
}

int gm_sm2_encode_hks_pub(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                          const uint8_t pub_y[GM_SM2_KEY_BYTES],
                          uint8_t *out, size_t out_cap, size_t *out_len)
{
    const size_t total = sizeof(struct gm_hks_ecc_mat_hdr) + 64u;
    if (!pub_x || !pub_y || !out || !out_len || out_cap < total) {
        return -1;
    }
    if (!gm_sm2_point_is_on_curve(pub_x, pub_y)) {
        return -1;
    }
    struct gm_hks_ecc_mat_hdr hdr;
    hdr.keyAlg  = 150u; /* HKS_ALG_SM2 */
    hdr.keySize = 256u;
    hdr.xSize   = 32u;
    hdr.ySize   = 32u;
    hdr.zSize   = 0u;
    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), pub_x, 32u);
    memcpy(out + sizeof(hdr) + 32u, pub_y, 32u);
    *out_len = total;
    return 0;
}

int gm_sm2_decode_pub_any(const uint8_t *buf, size_t len,
                          uint8_t pub_x[GM_SM2_KEY_BYTES],
                          uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!buf || len == 0u || !pub_x || !pub_y) {
        return -1;
    }
    /* 1. SPKI DER */
    if (buf[0] == 0x30u && gm_sm2_decode_spki(buf, len, pub_x, pub_y) == 0) {
        return 0;
    }
    /* 2. Uncompressed 0x04 || X(32) || Y(32) */
    if (len == GM_SM2_PUB_UNCOMP_BYTES && buf[0] == 0x04u) {
        if (gm_sm2_point_is_on_curve(buf + 1u, buf + 33u)) {
            memcpy(pub_x, buf + 1u, 32u);
            memcpy(pub_y, buf + 33u, 32u);
            return 0;
        }
        return -1;
    }
    /* 3. Raw X(32) || Y(32) */
    if (len == GM_SM2_PUB_XY_BYTES) {
        if (gm_sm2_point_is_on_curve(buf, buf + 32u)) {
            memcpy(pub_x, buf, 32u);
            memcpy(pub_y, buf + 32u, 32u);
            return 0;
        }
        return -1;
    }
    /* 4. OpenHarmony HksKeyMaterialEcc (alg == 150, keySize == 256, zSize == 0) */
    if (len >= sizeof(struct gm_hks_ecc_mat_hdr)) {
        struct gm_hks_ecc_mat_hdr hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.keyAlg == 150u && hdr.keySize == 256u &&
            hdr.xSize > 0u && hdr.xSize <= 32u &&
            hdr.ySize > 0u && hdr.ySize <= 32u &&
            hdr.zSize == 0u &&
            sizeof(hdr) + (size_t)hdr.xSize + (size_t)hdr.ySize == len) {
            uint8_t tx[32], ty[32];
            memset(tx, 0, sizeof(tx));
            memset(ty, 0, sizeof(ty));
            memcpy(tx + (32u - hdr.xSize), buf + sizeof(hdr), hdr.xSize);
            memcpy(ty + (32u - hdr.ySize), buf + sizeof(hdr) + hdr.xSize, hdr.ySize);
            if (!gm_sm2_point_is_on_curve(tx, ty)) {
                return -1;
            }
            memcpy(pub_x, tx, 32u);
            memcpy(pub_y, ty, 32u);
            return 0;
        }
    }
    return -1;
}

int gm_sm2_decode_priv_any(const uint8_t *buf, size_t len, bool require_pair,
                           uint8_t priv[GM_SM2_KEY_BYTES],
                           uint8_t pub_x[GM_SM2_KEY_BYTES],
                           uint8_t pub_y[GM_SM2_KEY_BYTES])
{
    if (!buf || len == 0u || !priv || !pub_x || !pub_y) {
        return -1;
    }
    /* 1. Raw 32-byte private key */
    if (len == GM_SM2_KEY_BYTES && !require_pair) {
        uint8_t tx[32], ty[32];
        if (gm_sm2_pub_from_priv(buf, tx, ty) != 0) {
            return -1;
        }
        memcpy(priv, buf, 32u);
        memcpy(pub_x, tx, 32u);
        memcpy(pub_y, ty, 32u);
        return 0;
    }
    /* 2. PKCS#8 or SEC1 DER */
    if (buf[0] == 0x30u && gm_sm2_decode_pkcs8(buf, len, priv, pub_x, pub_y) == 0) {
        return 0;
    }
    /* 3. OpenHarmony HksKeyMaterialEcc (alg == 150, keySize == 256, zSize > 0) */
    if (len >= sizeof(struct gm_hks_ecc_mat_hdr)) {
        struct gm_hks_ecc_mat_hdr hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.keyAlg == 150u && hdr.keySize == 256u &&
            hdr.xSize <= 32u && hdr.ySize <= 32u &&
            hdr.zSize > 0u && hdr.zSize <= 32u &&
            sizeof(hdr) + (size_t)hdr.xSize + (size_t)hdr.ySize + (size_t)hdr.zSize == len) {
            if (require_pair && (hdr.xSize == 0u || hdr.ySize == 0u)) {
                return -1;
            }
            if ((hdr.xSize == 0u) != (hdr.ySize == 0u)) {
                return -1;
            }
            uint8_t td[32], dx[32], dy[32];
            memset(td, 0, sizeof(td));
            memcpy(td + (32u - hdr.zSize), buf + sizeof(hdr) + hdr.xSize + hdr.ySize, hdr.zSize);
            if (gm_sm2_pub_from_priv(td, dx, dy) != 0) {
                gm_secure_zero(td, sizeof(td));
                return -1;
            }
            if (hdr.xSize > 0u) {
                uint8_t ix[32], iy[32];
                memset(ix, 0, sizeof(ix));
                memset(iy, 0, sizeof(iy));
                memcpy(ix + (32u - hdr.xSize), buf + sizeof(hdr), hdr.xSize);
                memcpy(iy + (32u - hdr.ySize), buf + sizeof(hdr) + hdr.xSize, hdr.ySize);
                if (!gm_ct_memeq(ix, dx, 32u) || !gm_ct_memeq(iy, dy, 32u)) {
                    gm_secure_zero(td, sizeof(td));
                    return -1;
                }
            }
            memcpy(priv, td, 32u);
            memcpy(pub_x, dx, 32u);
            memcpy(pub_y, dy, 32u);
            gm_secure_zero(td, sizeof(td));
            return 0;
        }
    }
    return -1;
}
