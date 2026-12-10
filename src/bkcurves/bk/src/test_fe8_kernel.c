/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* x86-64 and AArch64: the bk511 8x64 assembly against the portable C kernel, word
 * for word, on inputs anywhere below 2^512 (not only below p). Limbs are drawn
 * from {0, 1, 2^63, 2^64 - 1} as well as at random, to reach the carry paths
 * that random values almost never hit, and from directed() for the rare
 * branches of the reductions. Also checks r aliasing an input. */

#include <stdio.h>
#include <string.h>

#define BK_CURVE 511
#define BK_FE_8X64
#define BK_FE8_ASM
#include "bk_curve.h"
#include "field_impl.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}
static uint64_t pick(void) {
    static const uint64_t edge[4] = {0, 1, 0x8000000000000000ULL, ~(uint64_t)0};
    uint64_t r = rnd();
    return (r & 3) ? edge[r >> 62] : rnd();
}

/* The C versions, as field_8x64_impl.h uses them without BK_FE8_ASM. */
static void c_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) { uint64_t t[16]; bk_fe8_mul_wide_c(t, a, b); bk_fe8_reduce(r, t); }
static void c_sqr(uint64_t *r, const uint64_t *a) { uint64_t t[16]; bk_fe8_sqr_wide_c(t, a); bk_fe8_reduce(r, t); }
static void c_add(uint64_t *r, const uint64_t *a) {
    uint128_t acc = 0;
    int i;
    for (i = 0; i < 8; i++) { acc += (uint128_t)r[i] + a[i]; r[i] = (uint64_t)acc; acc >>= 64; }
    bk_fe8_fold(r, (uint64_t)acc);
}
static void c_mul_int(uint64_t *r, uint64_t k) {
    uint128_t acc = 0;
    int i;
    for (i = 0; i < 8; i++) { acc += (uint128_t)r[i] * k; r[i] = (uint64_t)acc; acc >>= 64; }
    bk_fe8_fold(r, (uint64_t)acc);
}
static void c_negate(uint64_t *r, const uint64_t *a) {
    uint128_t acc = (uint128_t)~a[0] - (BK_FE8_2C - 1);
    uint64_t borrow;
    int i;
    r[0] = (uint64_t)acc;
    for (i = 1; i < 8; i++) { acc = (uint128_t)~a[i] - (uint64_t)((acc >> 64) & 1); r[i] = (uint64_t)acc; }
    borrow = (uint64_t)(acc >> 64) & 1;
    r[0] -= BK_FE8_2C & -borrow;
}
static void c_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint128_t acc;
    uint64_t borrow = 0, t[8];
    int i;
    for (i = 0; i < 8; i++) {
        acc = (uint128_t)a[i] - b[i] - borrow;
        t[i] = (uint64_t)acc;
        borrow = (uint64_t)(acc >> 64) & 1;
    }
    acc = (uint128_t)t[0] - (BK_FE8_2C & -borrow);
    t[0] = (uint64_t)acc;
    for (i = 1; i < 8; i++) {
        acc = (uint128_t)t[i] - ((uint64_t)(acc >> 64) & 1);
        t[i] = (uint64_t)acc;
    }
    t[0] -= BK_FE8_2C & -((uint64_t)(acc >> 64) & 1);
    memcpy(r, t, sizeof(t));
}
static void c_half(uint64_t *r) {
    uint64_t mask = -(r[0] & 1), carry;
    uint128_t acc = 0;
    int i;
    for (i = 0; i < 8; i++) { acc += (uint128_t)r[i] + (bk_fe_p[i] & mask); r[i] = (uint64_t)acc; acc >>= 64; }
    carry = (uint64_t)acc;
    for (i = 0; i < 7; i++) r[i] = (r[i] >> 1) | (r[i + 1] << 63);
    r[7] = (r[7] >> 1) | (carry << 63);
}

/* A limb s with lo(s * 2C) just below 2^64, so folding it carries out of
 * word 0 (the fold ripple) and, in a one-chain reduction, wraps a column. */
static uint64_t near_wrap(void) {
    uint64_t m = 1 + rnd() % (BK_FE8_2C - 1);
    return (uint64_t)((((uint128_t)m << 64) - 1) / BK_FE8_2C);
}

/* Inputs that reach the rare branches of the reductions: a mixes near_wrap
 * limbs with all-ones and random limbs, b is one small word (a shift of a). */
static void directed(uint64_t *a, uint64_t *b) {
    static const uint64_t small[4] = {1, 2, 3, ~(uint64_t)0};
    int j;
    for (j = 0; j < 8; j++) {
        uint64_t r = rnd() & 3;
        a[j] = r == 0 ? near_wrap() : r == 1 ? ~(uint64_t)0 : rnd();
        b[j] = 0;
    }
    b[rnd() % 8] = small[rnd() & 3];
}

int main(void) {
    int i, j, failures = 0;
    if (!bk_fe_cpu_supported()) {
        printf("bk511 8x64 kernel: skipped (this CPU lacks BMI2/ADX)\n");
        return 0;
    }
    {
        /* The portable sqr against mul. A doubled cross product's high word
         * can be 2^64 - 1, and the carry into it once wrapped (found by the
         * AArch64 sqr_n check): this value reached that case. */
        static const uint64_t s[8] = {0x2f89f0bdULL, 0x17c4f85cULL, 0xfffffffffffffffeULL, 0xc000000000000002ULL,
                                      0x11d3ba48ULL, 0x17c4f85eULL, 0x7ec52c7ULL, 0x8000000000000001ULL};
        uint64_t x[8], y[8];
        c_sqr(x, s); c_mul(y, s, s);
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, s, sizeof(y)); bk_fe8_sqr_asm(y, y);
        if (memcmp(x, y, sizeof(x))) failures++;
    }
    /* Chains of squares (as in sqrt and inversion) reach values that
     * independent random inputs do not: asm against C, step by step. */
    for (i = 0; i < 2000; i++) {
        uint64_t x[8], y[8];
        for (j = 0; j < 8; j++) x[j] = (i & 1) ? pick() : rnd();
        memcpy(y, x, sizeof(y));
        for (j = 0; j < 64; j++) {
            c_sqr(x, x);
            bk_fe8_sqr_asm(y, y);
            if (memcmp(x, y, sizeof(x))) { failures++; memcpy(y, x, sizeof(y)); }
        }
    }
    for (i = 0; i < 200000; i++) {
        uint64_t a[8], b[8], x[8], y[8];
        uint64_t k = 1 + (rnd() % 32);
        for (j = 0; j < 8; j++) {
            a[j] = (i & 1) ? pick() : rnd();
            b[j] = (i & 2) ? pick() : rnd();
        }
        if (i % 3 == 2) directed(a, b);
        if (i % 7 == 0) for (j = 0; j < 8; j++) a[j] = ~(uint64_t)0;
        if (i % 11 == 0) for (j = 0; j < 8; j++) b[j] = ~(uint64_t)0;

        c_mul(x, a, b);
        memcpy(y, a, sizeof(y));
        bk_fe8_mul_asm(y, y, b); /* r aliases a */
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, b, sizeof(y));
        bk_fe8_mul_asm(y, a, y); /* r aliases b */
        if (memcmp(x, y, sizeof(x))) failures++;

        c_sqr(x, a);
        c_mul(y, a, a); /* the portable sqr against the portable mul */
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, a, sizeof(y));
        bk_fe8_sqr_asm(y, y);
        if (memcmp(x, y, sizeof(x))) failures++;

        memcpy(x, a, sizeof(x)); c_add(x, b);
        memcpy(y, a, sizeof(y)); bk_fe8_add_asm(y, b);
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, a, sizeof(y)); bk_fe8_add_asm(y, y); /* a + a */
        memcpy(x, a, sizeof(x)); c_add(x, a);
        if (memcmp(x, y, sizeof(x))) failures++;

        c_negate(x, a);
        memcpy(y, a, sizeof(y)); bk_fe8_negate_asm(y, y);
        if (memcmp(x, y, sizeof(x))) failures++;

        c_sub(x, a, b);
        memcpy(y, a, sizeof(y)); bk_fe8_sub_asm(y, y, b); /* r aliases a */
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, b, sizeof(y)); bk_fe8_sub_asm(y, a, y); /* r aliases b */
        if (memcmp(x, y, sizeof(x))) failures++;
        c_sub(x, b, a);
        bk_fe8_sub_asm(y, b, a);
        if (memcmp(x, y, sizeof(x))) failures++;

        c_sub(x, a, b); c_sub(x, x, b);
        memcpy(y, a, sizeof(y)); bk_fe8_sub2_asm(y, y, b); /* r aliases a */
        if (memcmp(x, y, sizeof(x))) failures++;
        memcpy(y, b, sizeof(y)); bk_fe8_sub2_asm(y, a, y); /* r aliases b */
        if (memcmp(x, y, sizeof(x))) failures++;

        memcpy(x, a, sizeof(x)); c_mul_int(x, k);
        memcpy(y, a, sizeof(y)); bk_fe8_mul_int_asm(y, k);
        if (memcmp(x, y, sizeof(x))) failures++;

        memcpy(x, a, sizeof(x)); c_mul_int(x, 3); c_half(x);
        memcpy(y, a, sizeof(y)); bk_fe8_mul3half_asm(y);
        if (memcmp(x, y, sizeof(x))) failures++;

#if defined(__aarch64__)
        {
            int n = 1 + (int)(rnd() % 24);
            memcpy(x, a, sizeof(x));
            for (j = 0; j < n; j++) c_sqr(x, x);
            memcpy(y, a, sizeof(y)); bk_fe8_sqr_n_asm(y, y, (uint64_t)n);
            if (memcmp(x, y, sizeof(x))) failures++;
        }
#endif

        memcpy(x, a, sizeof(x)); c_half(x);
        memcpy(y, a, sizeof(y)); bk_fe8_half_asm(y);
        if (memcmp(x, y, sizeof(x))) failures++;
    }
    if (failures) {
        printf("bk511 8x64 kernel: %d asm/C mismatches\n", failures);
        return 1;
    }
    printf("bk511 8x64 kernel: asm matches C\n");
    return 0;
}
