/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Unit tests for one curve, selected with -DBK_CURVE=383|511|256. Expected
 * values come from bk/tools/gen_testdata.py (Python integers). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bk_curve.h"
#include "bk_testrand.h"
#include "field_impl.h"
#if BK_CURVE != 256
#include "scalar_impl.h"
#include "group_impl.h"
#endif

#if BK_CURVE == 383
#include "testdata/bk383.h"
#define CURVE_NAME "bk383"
#elif BK_CURVE == 511
#include "testdata/bk511.h"
#define CURVE_NAME "bk511"
#else
#include "testdata/secp256k1.h"
#define CURVE_NAME "secp256k1 (generic field)"
#endif

static int failures = 0;

#define CHECK_T(cond, what, idx) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d %s [%d]\n", __FILE__, __LINE__, what, (int)(idx)); \
        failures++; \
    } \
} while (0)

static void load(secp256k1_fe *r, const unsigned char *b) {
    int ok = secp256k1_fe_set_bytes_limit(r, b);
    if (!ok) {
        fprintf(stderr, "FAIL: test input not below p\n");
        failures++;
    }
}

static int fe_is(secp256k1_fe *a, const unsigned char *want) {
    unsigned char got[BK_FE_BYTES];
    secp256k1_fe_normalize(a);
    secp256k1_fe_get_bytes(got, a);
    return memcmp(got, want, BK_FE_BYTES) == 0;
}

static void test_field(void) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r, t;
        unsigned char buf[BK_FE_BYTES];
        load(&a, td_fe_a[i]);
        load(&b, td_fe_b[i]);

        secp256k1_fe_get_bytes(buf, &a);
        CHECK_T(memcmp(buf, td_fe_a[i], BK_FE_BYTES) == 0, "bytes roundtrip", i);

        secp256k1_fe_mul(&r, &a, &b);
        CHECK_T(fe_is(&r, td_fe_mul[i]), "mul", i);
        secp256k1_fe_sqr(&r, &a);
        CHECK_T(fe_is(&r, td_fe_sqr[i]), "sqr", i);
        r = a;
        secp256k1_fe_add(&r, &b);
        CHECK_T(fe_is(&r, td_fe_add[i]), "add", i);
        secp256k1_fe_negate(&r, &a, 1);
        CHECK_T(fe_is(&r, td_fe_neg[i]), "negate", i);
        r = a;
        secp256k1_fe_half(&r);
        CHECK_T(fe_is(&r, td_fe_half[i]), "half", i);
        {
            secp256k1_fe u = a, v = a;
            unsigned char x1[BK_FE_BYTES], x2[BK_FE_BYTES];
            secp256k1_fe_mul_int(&u, 3);
            secp256k1_fe_half(&u);
            secp256k1_fe_mul_3_half(&v);
            secp256k1_fe_normalize(&u);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_get_bytes(x1, &u);
            secp256k1_fe_get_bytes(x2, &v);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "mul_3_half", i);
        }
        secp256k1_fe_inv(&r, &a);
        CHECK_T(fe_is(&r, td_fe_inv[i]), "inv", i);
        secp256k1_fe_inv_var(&r, &a);
        CHECK_T(fe_is(&r, td_fe_inv[i]), "inv_var", i);
        CHECK_T(secp256k1_fe_sqrt(&r, &a) == td_fe_is_square[i], "sqrt flag", i);
        CHECK_T(fe_is(&r, td_fe_sqrt[i]), "sqrt value", i);
        CHECK_T(secp256k1_fe_is_square_var(&a) == td_fe_is_square[i], "is_square_var", i);

        /* sub agrees with negate and add, in both orders and aliased. */
        {
            secp256k1_fe u, v;
            unsigned char x1[BK_FE_BYTES], x2[BK_FE_BYTES];
            secp256k1_fe_negate(&u, &b, 1);
            secp256k1_fe_add(&u, &a);
            secp256k1_fe_sub(&v, &a, &b, 1);
            secp256k1_fe_normalize(&u);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_get_bytes(x1, &u);
            secp256k1_fe_get_bytes(x2, &v);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub a - b", i);
            v = b;
            secp256k1_fe_sub(&v, &a, &v, 1);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_get_bytes(x2, &v);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub a - b, r aliases b", i);
            v = a;
            secp256k1_fe_sub(&v, &v, &a, 1);
            CHECK_T(secp256k1_fe_normalizes_to_zero(&v), "sub a - a", i);
            /* sub2 agrees with subtracting twice, and aliased. */
            secp256k1_fe_sub(&u, &a, &b, 1);
            secp256k1_fe_sub(&u, &u, &b, 1);
            secp256k1_fe_sub2(&v, &a, &b, 1);
            secp256k1_fe_normalize(&u);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_get_bytes(x1, &u);
            secp256k1_fe_get_bytes(x2, &v);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub2 a - 2b", i);
            v = b;
            secp256k1_fe_sub2(&v, &a, &v, 1);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_get_bytes(x2, &v);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub2 a - 2b, r aliases b", i);
        }

        /* normalizes_to_zero on a + (-a), at magnitude 2. */
        secp256k1_fe_negate(&t, &a, 1);
        secp256k1_fe_add(&t, &a);
        CHECK_T(secp256k1_fe_normalizes_to_zero(&t), "normalizes_to_zero", i);
        CHECK_T(secp256k1_fe_normalizes_to_zero_var(&t), "normalizes_to_zero_var", i);
        t = a;
        secp256k1_fe_add_int(&t, 1);
        /* a + 1 is zero only for a = p - 1 (index 3). */
        CHECK_T(secp256k1_fe_normalizes_to_zero(&t) == (i == 3), "a+1 zero test", i);
        CHECK_T(secp256k1_fe_normalizes_to_zero_var(&t) == (i == 3), "a+1 zero test var", i);

        /* storage roundtrip */
        {
            secp256k1_fe_storage s;
            secp256k1_fe_to_storage(&s, &a);
            secp256k1_fe_from_storage(&r, &s);
            CHECK_T(fe_is(&r, td_fe_a[i]), "storage", i);
        }
        /* normalize_var agrees */
        secp256k1_fe_mul(&r, &a, &b);
        secp256k1_fe_normalize_var(&r);
        secp256k1_fe_get_bytes(buf, &r);
        CHECK_T(memcmp(buf, td_fe_mul[i], BK_FE_BYTES) == 0, "normalize_var", i);
    }
    /* Limbs at their magnitude bounds. */
    {
        secp256k1_fe a, r, pm1;
        secp256k1_fe_get_bounds(&a, 8);
        secp256k1_fe_sqr(&r, &a);
        CHECK_T(fe_is(&r, td_fe_bounds[0]), "bounds(8) sqr", 0);
        {
            secp256k1_fe a2;
            secp256k1_fe_get_bounds(&a2, 8);
            secp256k1_fe_mul(&r, &a, &a2);
            CHECK_T(fe_is(&r, td_fe_bounds[0]), "bounds(8) mul", 0);
        }
        load(&pm1, td_fe_a[3]);
        secp256k1_fe_mul(&r, &a, &pm1);
        CHECK_T(fe_is(&r, td_fe_bounds[1]), "bounds(8) * (p-1)", 1);
        secp256k1_fe_get_bounds(&r, 32);
        CHECK_T(fe_is(&r, td_fe_bounds[2]), "normalize bounds(32)", 2);
        secp256k1_fe_get_bounds(&r, 32);
        secp256k1_fe_normalize_var(&r);
        {
            unsigned char buf[BK_FE_BYTES];
            secp256k1_fe_get_bytes(buf, &r);
            CHECK_T(memcmp(buf, td_fe_bounds[2], BK_FE_BYTES) == 0, "normalize_var bounds(32)", 2);
        }
        secp256k1_fe_get_bounds(&a, 31);
        secp256k1_fe_negate(&r, &a, 31);
        CHECK_T(fe_is(&r, td_fe_bounds[3]), "negate bounds(31)", 3);
        /* sub at its magnitude bound: 0 - bounds(30), against negate and
         * add. A small a leaves no slack to hide a short multiple of p. */
        {
            secp256k1_fe u, v, w;
            unsigned char x1[BK_FE_BYTES], x2[BK_FE_BYTES];
            secp256k1_fe_set_int(&u, 0);
            secp256k1_fe_get_bounds(&w, 30);
            secp256k1_fe_sub(&v, &u, &w, 30);
            secp256k1_fe_negate(&w, &w, 30);
            secp256k1_fe_add(&w, &u);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_normalize(&w);
            secp256k1_fe_get_bytes(x1, &v);
            secp256k1_fe_get_bytes(x2, &w);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub 0 - bounds(30)", 0);
            /* and sub2: 0 - 2*bounds(15) */
            secp256k1_fe_get_bounds(&w, 15);
            secp256k1_fe_sub2(&v, &u, &w, 15);
            secp256k1_fe_add(&w, &w);
            secp256k1_fe_negate(&w, &w, 30);
            secp256k1_fe_normalize(&v);
            secp256k1_fe_normalize(&w);
            secp256k1_fe_get_bytes(x1, &v);
            secp256k1_fe_get_bytes(x2, &w);
            CHECK_T(memcmp(x1, x2, BK_FE_BYTES) == 0, "sub2 0 - 2*bounds(15)", 0);
        }
        secp256k1_fe_get_bounds(&r, 31);
        secp256k1_fe_half(&r);
        CHECK_T(fe_is(&r, td_fe_bounds[4]), "half bounds(31)", 4);
        secp256k1_fe_get_bounds(&r, 8);
        secp256k1_fe_normalize_weak(&r);
        CHECK_T(fe_is(&r, td_fe_bounds[5]), "normalize_weak bounds(8)", 5);
        secp256k1_fe_get_bounds(&r, 8);
        secp256k1_fe_get_bounds(&a, 8);
        secp256k1_fe_add(&r, &a);
        CHECK_T(fe_is(&r, td_fe_bounds[6]), "bounds(8) + bounds(8)", 6);
        secp256k1_fe_get_bounds(&r, 8);
        secp256k1_fe_mul_int(&r, 4);
        CHECK_T(fe_is(&r, td_fe_bounds[7]), "bounds(8) * 4", 7);
        secp256k1_fe_get_bounds(&r, 8);
        secp256k1_fe_add_int(&r, 7);
        CHECK_T(fe_is(&r, td_fe_bounds[8]), "bounds(8) + 7", 8);
        /* Regression test: fe_is_square_var accepts inputs up to magnitude 32
         * (including unnormalized values with magnitude > 8, e.g. from
         * ge_x_frac_on_curve_var when B = 14). Runs with and without VERIFY. */
        {
            secp256k1_fe hi, hi_norm;
            int k;
            secp256k1_fe_get_bounds(&hi, 32);
            hi_norm = hi;
            secp256k1_fe_normalize_var(&hi_norm);
            CHECK_T(secp256k1_fe_is_square_var(&hi) == secp256k1_fe_is_square_var(&hi_norm),
                    "is_square_var bounds(32)", 0);
            for (k = 0; k < TD_FE_COUNT; k++) {
                secp256k1_fe base, scaled, norm;
                load(&base, td_fe_a[k]);
                /* Construct magnitude 15 (= 1 + 14) and magnitude 32 inputs. */
                scaled = base;
                secp256k1_fe_mul_int(&scaled, 15);
                norm = scaled;
                secp256k1_fe_normalize_var(&norm);
                CHECK_T(secp256k1_fe_is_square_var(&scaled) == secp256k1_fe_is_square_var(&norm),
                        "is_square_var mag 15", k);
                scaled = base;
                secp256k1_fe_mul_int(&scaled, 32);
                norm = scaled;
                secp256k1_fe_normalize_var(&norm);
                CHECK_T(secp256k1_fe_is_square_var(&scaled) == secp256k1_fe_is_square_var(&norm),
                        "is_square_var mag 32", k);
            }
        }
#ifdef BK_FE_HAS_MUL_LOW
        /* Direct limb-bound edge tests for bk_fe_mul_low (Regime 1, Regime 2,
         * r == a aliasing, chained calls, and normal table inputs). */
        {
            secp256k1_fe a_hi, b_hi, an, bn, got, ref;
            int k, j;
            /* Regime 1 max: a[0..N-2] <= M+256, a[N-1] <= 2*TOPM;
             * b[0..N-2] <= 15*M+256, b[N-1] <= 15*TOPM+256. */
            for (j = 0; j < BK_FE_N - 1; j++) {
                a_hi.n[j] = BK_FE_M + 256;
                b_hi.n[j] = 15 * BK_FE_M + 256;
            }
            a_hi.n[BK_FE_N - 1] = 2 * BK_FE_TOPM;
            b_hi.n[BK_FE_N - 1] = 15 * BK_FE_TOPM + 256;
#ifdef VERIFY
            a_hi.magnitude = 1; a_hi.normalized = 0;
            b_hi.magnitude = 8; b_hi.normalized = 0;
#endif
            an = a_hi; bn = b_hi;
            secp256k1_fe_normalize(&an); secp256k1_fe_normalize(&bn);
            secp256k1_fe_mul(&ref, &an, &bn);
            bk_fe_mul_low(&got, &a_hi, &b_hi);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "mul_low regime1 max", 0);
            got = a_hi;
            bk_fe_mul_low(&got, &got, &b_hi);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "mul_low regime1 alias", 0);

            /* Regime 2 max: a[0..N-2] <= 5*M/2+256, a[N-1] <= 5*TOPM/2+256;
             * b[0..N-2] <= 5*M+768, b[N-1] <= 5*TOPM+3*BK_FE_FRESH_TOP_EXCESS. */
            for (j = 0; j < BK_FE_N - 1; j++) {
                a_hi.n[j] = (5 * BK_FE_M) / 2 + 256;
                b_hi.n[j] = 5 * BK_FE_M + 768;
            }
            a_hi.n[BK_FE_N - 1] = (5 * BK_FE_TOPM) / 2 + 256;
            b_hi.n[BK_FE_N - 1] = 5 * BK_FE_TOPM + 3 * BK_FE_FRESH_TOP_EXCESS;
#ifdef VERIFY
            a_hi.magnitude = 2; a_hi.normalized = 0;
            b_hi.magnitude = 3; b_hi.normalized = 0;
#endif
            an = a_hi; bn = b_hi;
            secp256k1_fe_normalize(&an); secp256k1_fe_normalize(&bn);
            secp256k1_fe_mul(&ref, &an, &bn);
            bk_fe_mul_low(&got, &a_hi, &b_hi);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "mul_low regime2 max", 0);
            got = a_hi;
            bk_fe_mul_low(&got, &got, &b_hi);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "mul_low regime2 alias", 0);
            /* Chained mul_low (output feeds back as a, matching fe_bench). */
            bk_fe_mul_low(&got, &got, &b_hi);
            secp256k1_fe_mul(&ref, &ref, &bn);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "mul_low chained", 0);

            for (k = 0; k < TD_FE_COUNT; k++) {
                load(&an, td_fe_a[k]);
                load(&bn, td_fe_b[k]);
                bk_fe_mul_low(&got, &an, &bn);
                CHECK_T(fe_is(&got, td_fe_mul[k]), "mul_low table", k);
            }
        }
#endif
#ifdef BK_FE_HAS_SQR_LOW
        /* Direct limb-bound edge tests for bk_fe_sqr_low (a[0..N-2] <= 3*M+256,
         * a[N-1] <= 4*TOPM), including r == a aliasing and chained calls. */
        {
            secp256k1_fe a_hi, an, got, ref;
            int k, j;
            for (j = 0; j < BK_FE_N - 1; j++) {
                a_hi.n[j] = 3 * BK_FE_M + 256;
            }
            a_hi.n[BK_FE_N - 1] = 4 * BK_FE_TOPM;
#ifdef VERIFY
            a_hi.magnitude = 2; a_hi.normalized = 0;
#endif
            an = a_hi;
            secp256k1_fe_normalize(&an);
            secp256k1_fe_sqr(&ref, &an);
            bk_fe_sqr_low(&got, &a_hi);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "sqr_low max", 0);
            got = a_hi;
            bk_fe_sqr_low(&got, &got);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "sqr_low max alias", 0);
            bk_fe_sqr_low(&got, &got);
            secp256k1_fe_sqr(&ref, &ref);
            CHECK_T(secp256k1_fe_equal(&ref, &got), "sqr_low chained", 0);
            for (k = 0; k < TD_FE_COUNT; k++) {
                load(&an, td_fe_a[k]);
                bk_fe_sqr_low(&got, &an);
                CHECK_T(fe_is(&got, td_fe_sqr[k]), "sqr_low table", k);
            }
        }
#endif
    }
    {
        int j;
        for (j = 0; j < TD_FE_REJECT_COUNT; j++) {
            secp256k1_fe r;
            CHECK_T(!secp256k1_fe_set_bytes_limit(&r, td_fe_reject[j]), "reject >= p", j);
        }
    }
    /* Test secp256k1_fe_set_bytes_mod on valid inputs and overflow inputs (p, p+1, 2^K, 2^(8*L)-1). */
    {
        int j;
        secp256k1_fe r, expected;
        unsigned char buf[BK_FE_BYTES];
        for (j = 0; j < TD_FE_COUNT; j++) {
            secp256k1_fe_set_bytes_mod(&r, td_fe_a[j]);
            CHECK_T(fe_is(&r, td_fe_a[j]), "set_bytes_mod valid", j);
        }
        /* p reduces to 0; p + 1 reduces to 1. */
        secp256k1_fe_set_bytes_mod(&r, td_fe_reject[0]);
        CHECK_T(secp256k1_fe_normalizes_to_zero(&r), "set_bytes_mod p == 0", 0);
        memcpy(buf, td_fe_reject[0], BK_FE_BYTES);
        {
            int k;
            for (k = BK_FE_BYTES - 1; k >= 0; k--) {
                buf[k] += 1;
                if (buf[k] != 0) break;
            }
        }
        secp256k1_fe_set_bytes_mod(&r, buf);
        secp256k1_fe_set_int(&expected, 1);
        CHECK_T(secp256k1_fe_equal(&r, &expected), "set_bytes_mod p+1 == 1", 0);
        /* All 0xFF: (2^(8*L) - 1) + 1 == 2^(8*L) == 2^(8*L - K) * C (mod p). */
        memset(buf, 0xFF, BK_FE_BYTES);
        secp256k1_fe_set_bytes_mod(&r, buf);
        secp256k1_fe_add_int(&r, 1);
        {
            unsigned char cbytes[BK_FE_BYTES];
            uint64_t val = (uint64_t)BK_FE_C << (8 * BK_FE_BYTES - BK_FE_K);
            int k;
            memset(cbytes, 0, BK_FE_BYTES);
            for (k = 0; k < 8; k++) {
                cbytes[BK_FE_BYTES - 1 - k] = (unsigned char)(val >> (8 * k));
            }
            load(&expected, cbytes);
            CHECK_T(secp256k1_fe_equal(&expected, &r), "set_bytes_mod all-0xFF", 0);
        }
        /* Top bit only (0x80, 0x00, ...): 2^(8*L - 1) == C (mod p) when K == 8*L - 1. */
        if (BK_FE_K == 8 * BK_FE_BYTES - 1) {
            unsigned char cbytes[BK_FE_BYTES];
            uint64_t val = (uint64_t)BK_FE_C;
            int k;
            memset(buf, 0, BK_FE_BYTES);
            buf[0] = 0x80;
            secp256k1_fe_set_bytes_mod(&r, buf);
            memset(cbytes, 0, BK_FE_BYTES);
            for (k = 0; k < 8; k++) {
                cbytes[BK_FE_BYTES - 1 - k] = (unsigned char)(val >> (8 * k));
            }
            load(&expected, cbytes);
            CHECK_T(secp256k1_fe_equal(&expected, &r), "set_bytes_mod 2^K == C", 0);
        }
    }
    /* Crafted and randomized constant-time modinv / fe_inv checks (powers of 2,
     * alternating bit patterns, Fibonacci-like long-gcd ratios, aliasing, and
     * high-magnitude unnormalized inputs). */
    {
        secp256k1_fe a, inv_ct, inv_v, prod, one, prev, cur;
        int j;
        secp256k1_fe_set_int(&one, 1);

        /* Powers of 2 across the full field bitwidth, and their negations. */
        secp256k1_fe_set_int(&a, 1);
        for (j = 0; j < BK_FE_K; j++) {
            secp256k1_fe neg_a;
            secp256k1_fe_inv(&inv_ct, &a);
            secp256k1_fe_inv_var(&inv_v, &a);
            CHECK_T(secp256k1_fe_equal(&inv_ct, &inv_v), "fe_inv pow2 == var", j);
            secp256k1_fe_mul(&prod, &a, &inv_ct);
            CHECK_T(secp256k1_fe_equal(&prod, &one), "fe_inv pow2 * inv == 1", j);

            secp256k1_fe_negate(&neg_a, &a, 1);
            secp256k1_fe_inv(&inv_ct, &neg_a);
            secp256k1_fe_inv_var(&inv_v, &neg_a);
            CHECK_T(secp256k1_fe_equal(&inv_ct, &inv_v), "fe_inv -pow2 == var", j);
            secp256k1_fe_mul(&prod, &neg_a, &inv_ct);
            CHECK_T(secp256k1_fe_equal(&prod, &one), "fe_inv -pow2 * inv == 1", j);

            secp256k1_fe_add(&a, &a);
            secp256k1_fe_normalize_weak(&a);
        }

        /* Alternating bit patterns and Fibonacci-like sequence (high divstep counts). */
        {
            unsigned char pat[BK_FE_BYTES];
            memset(pat, 0x55, BK_FE_BYTES);
            pat[0] &= 0x7f;
            load(&cur, pat);
            memset(pat, 0xAA, BK_FE_BYTES);
            pat[0] &= 0x3f;
            load(&prev, pat);
            for (j = 0; j < 64; j++) {
                secp256k1_fe next;
                secp256k1_fe_inv(&inv_ct, &cur);
                secp256k1_fe_inv_var(&inv_v, &cur);
                CHECK_T(secp256k1_fe_equal(&inv_ct, &inv_v), "fe_inv fib == var", j);
                if (!secp256k1_fe_normalizes_to_zero(&cur)) {
                    secp256k1_fe_mul(&prod, &cur, &inv_ct);
                    CHECK_T(secp256k1_fe_equal(&prod, &one), "fe_inv fib * inv == 1", j);
                }
                next = cur;
                secp256k1_fe_add(&next, &prev);
                secp256k1_fe_normalize_weak(&next);
                prev = cur;
                cur = next;
            }
        }

        /* Aliased r == x and unnormalized inputs across all test vectors. */
        for (j = 0; j < TD_FE_COUNT; j++) {
            secp256k1_fe x, u, r;
            load(&x, td_fe_a[j]);
            u = x;
            secp256k1_fe_inv(&u, &u);
            CHECK_T(fe_is(&u, td_fe_inv[j]), "fe_inv aliased", j);
            secp256k1_fe_negate(&u, &x, 1);
            secp256k1_fe_negate(&u, &u, 2);
            secp256k1_fe_inv(&r, &u);
            CHECK_T(fe_is(&r, td_fe_inv[j]), "fe_inv unnormalized", j);
        }

        /* Deterministic pseudo-random field elements: fe_inv == fe_inv_var. */
        {
            uint64_t seed = 0x243f6a8885a308d3ULL;
            for (j = 0; j < 128; j++) {
                unsigned char buf[BK_FE_BYTES];
                int k;
                for (k = 0; k < BK_FE_BYTES; k++) {
                    seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
                    buf[k] = (unsigned char)(seed >> 56);
                }
                buf[0] &= 0x3f;
                load(&a, buf);
                secp256k1_fe_inv(&inv_ct, &a);
                secp256k1_fe_inv_var(&inv_v, &a);
                CHECK_T(secp256k1_fe_equal(&inv_ct, &inv_v), "fe_inv rand == var", j);
                if (!secp256k1_fe_normalizes_to_zero(&a)) {
                    secp256k1_fe_mul(&prod, &a, &inv_ct);
                    CHECK_T(secp256k1_fe_equal(&prod, &one), "fe_inv rand * inv == 1", j);
                }
            }
        }
    }
#if BK_CURVE != 256
    /* Exercise modinv64 / modinv32 directly against the dense group order n
     * (whose middle limbs are non-trivial, unlike p = 2^K - C). */
    {
#if defined(SECP256K1_WIDEMUL_INT128)
        static const secp256k1_modinv64_modinfo modinfo_n = {
            {BK_MODINV64_N},
            BK_MODINV64_N_INV62
        };
        int j;
        for (j = 0; j < 32; j++) {
            secp256k1_modinv64_signed62 x_ct, x_v, orig;
            int k;
            memset(&orig, 0, sizeof(orig));
            if (j == 0) {
                /* 0 -> 0 */
            } else if (j == 1) {
                orig.v[0] = 1;
            } else if (j == 2) {
                /* n - 1 */
                orig = modinfo_n.modulus;
                orig.v[0] -= 1;
            } else if (j == 3) {
                /* n - 2 */
                orig = modinfo_n.modulus;
                orig.v[0] -= 2;
            } else {
                /* Crafted dense values < n with varied top/middle limbs. */
                uint64_t seed = (uint64_t)j * 0x9e3779b97f4a7c15ULL + 1;
                for (k = 0; k < BK_MODINV64_LIMBS - 1; k++) {
                    seed = seed * 6364136223846793005ULL + 1;
                    orig.v[k] = (int64_t)(seed & (UINT64_MAX >> 2));
                }
                orig.v[BK_MODINV64_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV64_LIMBS - 1] >> 1;
            }
            x_ct = orig;
            x_v = orig;
            secp256k1_modinv64(&x_ct, &modinfo_n);
            secp256k1_modinv64_var(&x_v, &modinfo_n);
            CHECK_T(memcmp(&x_ct, &x_v, sizeof(x_ct)) == 0, "modinv64(n) ct == var", j);
            /* Double inversion recovers original x. */
            secp256k1_modinv64(&x_ct, &modinfo_n);
            CHECK_T(memcmp(&x_ct, &orig, sizeof(x_ct)) == 0, "modinv64(n) inv(inv(x)) == x", j);
        }
        /* T-06: Odd moduli across varied bit widths (3 <= m < 2^BK_FE_K).
         * modinfo stores m^-1 mod 2^62 (Newton's method: inv *= 2 - m * inv).
         * Every tested nonzero x in {1, 2, m-1, (m+1)/2} is coprime to any odd m >= 3. */
        {
            static const uint64_t small_mods[4] = { 3ULL, 5ULL, 65537ULL, ((uint64_t)1 << 61) - 1 };
            int m_idx;
            for (m_idx = 0; m_idx < 20; m_idx++) {
                secp256k1_modinv64_modinfo mi;
                uint64_t inv62, m0;
                int k, top_limb, top_bits;
                memset(&mi, 0, sizeof(mi));
                if (m_idx < 4) {
                    mi.modulus.v[0] = (int64_t)small_mods[m_idx];
                } else {
                    int bitlen = 8 + (int)bk_testrand_int(BK_FE_K - 8);
                    top_limb = (bitlen - 1) / 62;
                    top_bits = bitlen - 62 * top_limb;
                    for (k = 0; k < top_limb; k++) {
                        mi.modulus.v[k] = (int64_t)(bk_testrand_bits(31) | ((uint64_t)bk_testrand_bits(31) << 31));
                    }
                    mi.modulus.v[top_limb] = (int64_t)(((uint64_t)1 << (top_bits - 1)) |
                        ((top_bits > 1) ? ((bk_testrand_bits(31) | ((uint64_t)bk_testrand_bits(31) << 31)) & (((uint64_t)1 << (top_bits - 1)) - 1)) : 0));
                    mi.modulus.v[0] |= 1;
                }
                m0 = (uint64_t)mi.modulus.v[0];
                inv62 = m0;
                for (k = 0; k < 5; k++) inv62 *= 2 - m0 * inv62;
                mi.modulus_inv62 = inv62 & (UINT64_MAX >> 2);
                /* Test x in {0, 1, m-1, 2 (when m>3), (m+1)/2 (inverse of 2!)}. */
                for (k = 0; k < 5; k++) {
                    secp256k1_modinv64_signed62 orig, x_ct, x_v, half_m;
                    int l;
                    memset(&orig, 0, sizeof(orig));
                    memset(&half_m, 0, sizeof(half_m));
                    if (k == 0) {
                        /* 0 -> 0 */
                    } else if (k == 1) {
                        orig.v[0] = 1;
                    } else if (k == 2) {
                        orig = mi.modulus;
                        orig.v[0] -= 1;
                    } else if (k == 3) {
                        orig.v[0] = 2;
                    } else {
                        /* (m + 1) / 2 == 2^-1 mod m for every odd m >= 3. */
                        int64_t carry = 1;
                        for (l = 0; l < BK_MODINV64_LIMBS; l++) {
                            int64_t sum = mi.modulus.v[l] + carry;
                            half_m.v[l] = sum & (int64_t)(UINT64_MAX >> 2);
                            carry = sum >> 62;
                        }
                        for (l = 0; l < BK_MODINV64_LIMBS; l++) {
                            int64_t lo_next = (l + 1 < BK_MODINV64_LIMBS) ? (half_m.v[l + 1] & 1) : 0;
                            orig.v[l] = (half_m.v[l] >> 1) | (lo_next << 61);
                        }
                    }
                    x_ct = orig;
                    x_v = orig;
                    secp256k1_modinv64(&x_ct, &mi);
                    secp256k1_modinv64_var(&x_v, &mi);
                    CHECK_T(memcmp(&x_ct, &x_v, sizeof(x_ct)) == 0, "modinv64(rand) ct == var", m_idx * 10 + k);
                    if (k == 4) {
                        /* inv((m+1)/2) == 2 mod m! */
                        secp256k1_modinv64_signed62 two;
                        memset(&two, 0, sizeof(two));
                        two.v[0] = 2;
                        CHECK_T(memcmp(&x_ct, &two, sizeof(x_ct)) == 0, "modinv64(rand) inv((m+1)/2)==2", m_idx);
                    }
                    secp256k1_modinv64(&x_ct, &mi);
                    CHECK_T(memcmp(&x_ct, &orig, sizeof(x_ct)) == 0, "modinv64(rand) inv(inv(x))==x", m_idx * 10 + k);
                }
            }
        }
#elif defined(SECP256K1_WIDEMUL_INT64)
        static const secp256k1_modinv32_modinfo modinfo_n = {
            {BK_MODINV32_N},
            BK_MODINV32_N_INV30
        };
        int j;
        for (j = 0; j < 32; j++) {
            secp256k1_modinv32_signed30 x_ct, x_v, orig;
            int k;
            memset(&orig, 0, sizeof(orig));
            if (j == 0) {
                /* 0 -> 0 */
            } else if (j == 1) {
                orig.v[0] = 1;
            } else if (j == 2) {
                orig = modinfo_n.modulus;
                orig.v[0] -= 1;
            } else if (j == 3) {
                orig = modinfo_n.modulus;
                orig.v[0] -= 2;
            } else {
                uint64_t seed = (uint64_t)j * 0x9e3779b97f4a7c15ULL + 1;
                for (k = 0; k < BK_MODINV32_LIMBS - 1; k++) {
                    seed = seed * 6364136223846793005ULL + 1;
                    orig.v[k] = (int32_t)(seed & (UINT32_MAX >> 2));
                }
                orig.v[BK_MODINV32_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV32_LIMBS - 1] >> 1;
            }
            x_ct = orig;
            x_v = orig;
            secp256k1_modinv32(&x_ct, &modinfo_n);
            secp256k1_modinv32_var(&x_v, &modinfo_n);
            CHECK_T(memcmp(&x_ct, &x_v, sizeof(x_ct)) == 0, "modinv32(n) ct == var", j);
            secp256k1_modinv32(&x_ct, &modinfo_n);
            CHECK_T(memcmp(&x_ct, &orig, sizeof(x_ct)) == 0, "modinv32(n) inv(inv(x)) == x", j);
        }
        /* T-06: Odd moduli across varied bit widths (3 <= m < 2^BK_FE_K); every
         * tested nonzero x in {1, 2, m-1, (m+1)/2} is coprime to any odd m >= 3. */
        {
            static const uint32_t small_mods[4] = { 3UL, 5UL, 65537UL, ((uint32_t)1 << 29) - 1 };
            int m_idx;
            for (m_idx = 0; m_idx < 20; m_idx++) {
                secp256k1_modinv32_modinfo mi;
                uint32_t inv30, m0;
                int k, top_limb, top_bits;
                memset(&mi, 0, sizeof(mi));
                if (m_idx < 4) {
                    mi.modulus.v[0] = (int32_t)small_mods[m_idx];
                } else {
                    int bitlen = 8 + (int)bk_testrand_int(BK_FE_K - 8);
                    top_limb = (bitlen - 1) / 30;
                    top_bits = bitlen - 30 * top_limb;
                    for (k = 0; k < top_limb; k++) {
                        mi.modulus.v[k] = (int32_t)bk_testrand_bits(30);
                    }
                    mi.modulus.v[top_limb] = (int32_t)(((uint32_t)1 << (top_bits - 1)) |
                        ((top_bits > 1) ? ((uint32_t)bk_testrand_bits(30) & (((uint32_t)1 << (top_bits - 1)) - 1)) : (uint32_t)0));
                    mi.modulus.v[0] |= 1;
                }
                m0 = (uint32_t)mi.modulus.v[0];
                inv30 = m0;
                for (k = 0; k < 4; k++) inv30 *= 2 - m0 * inv30;
                mi.modulus_inv30 = inv30 & (UINT32_MAX >> 2);
                for (k = 0; k < 5; k++) {
                    secp256k1_modinv32_signed30 orig, x_ct, x_v, half_m;
                    int l;
                    memset(&orig, 0, sizeof(orig));
                    memset(&half_m, 0, sizeof(half_m));
                    if (k == 0) {
                    } else if (k == 1) {
                        orig.v[0] = 1;
                    } else if (k == 2) {
                        orig = mi.modulus;
                        orig.v[0] -= 1;
                    } else if (k == 3) {
                        orig.v[0] = 2;
                    } else {
                        int32_t carry = 1;
                        for (l = 0; l < BK_MODINV32_LIMBS; l++) {
                            int32_t sum = mi.modulus.v[l] + carry;
                            half_m.v[l] = sum & (int32_t)(UINT32_MAX >> 2);
                            carry = sum >> 30;
                        }
                        for (l = 0; l < BK_MODINV32_LIMBS; l++) {
                            int32_t lo_next = (l + 1 < BK_MODINV32_LIMBS) ? (half_m.v[l + 1] & 1) : 0;
                            orig.v[l] = (half_m.v[l] >> 1) | (lo_next << 29);
                        }
                    }
                    x_ct = orig;
                    x_v = orig;
                    secp256k1_modinv32(&x_ct, &mi);
                    secp256k1_modinv32_var(&x_v, &mi);
                    CHECK_T(memcmp(&x_ct, &x_v, sizeof(x_ct)) == 0, "modinv32(rand) ct == var", m_idx * 10 + k);
                    if (k == 4) {
                        secp256k1_modinv32_signed30 two;
                        memset(&two, 0, sizeof(two));
                        two.v[0] = 2;
                        CHECK_T(memcmp(&x_ct, &two, sizeof(x_ct)) == 0, "modinv32(rand) inv((m+1)/2)==2", m_idx);
                    }
                    secp256k1_modinv32(&x_ct, &mi);
                    CHECK_T(memcmp(&x_ct, &orig, sizeof(x_ct)) == 0, "modinv32(rand) inv(inv(x))==x", m_idx * 10 + k);
                }
            }
        }
#endif
    }
#endif
}

/* Independent Euler's criterion reference: a^((p - 1) / 2) in {0, 1} mod p. */
static int fe_is_square_euler_ref(const secp256k1_fe *x) {
    secp256k1_fe xn = *x, t;
    secp256k1_fe_normalize_weak(&xn);
    bk_fe_pow_schedule(&t, &xn, BK_FE_POW_LEGENDRE_ONES, BK_FE_POW_LEGENDRE_LOWBITS, BK_FE_POW_LEGENDRE_LOW);
    secp256k1_fe_normalize_var(&t);
    {
        unsigned char b[BK_FE_BYTES];
        int i;
        secp256k1_fe_get_bytes(b, &t);
        for (i = 0; i < BK_FE_BYTES - 1; i++) {
            if (b[i] != 0) return 0;
        }
        return b[BK_FE_BYTES - 1] <= 1;
    }
}

static void check_is_square_all(const secp256k1_fe *x, const char *label, int idx) {
    secp256k1_fe xn = *x, root;
    int got_jac = secp256k1_fe_is_square_var(x);
    int ref_euler = fe_is_square_euler_ref(x);
    int ref_sqrt;
    secp256k1_fe_normalize_weak(&xn);
    ref_sqrt = secp256k1_fe_sqrt(&root, &xn);
    CHECK_T(got_jac == ref_euler, label, idx);
    CHECK_T(got_jac == ref_sqrt, label, idx);
}

static void test_fe_is_square_jacobi(int count) {
    int i;
    secp256k1_fe a, b, sq, neg, prod;

    /* Zero (normalized and unnormalized non-zero multiple of p). */
    secp256k1_fe_set_int(&a, 0);
    check_is_square_all(&a, "jacobi is_square(0)", 0);
    secp256k1_fe_negate(&a, &a, 0);
    check_is_square_all(&a, "jacobi is_square(0+2p)", 0);

    /* Small integers and their negatives. */
    for (i = 1; i <= 16; i++) {
        secp256k1_fe_set_int_unchecked(&a, i);
        check_is_square_all(&a, "jacobi is_square(small)", i);
        secp256k1_fe_negate(&neg, &a, 1);
        check_is_square_all(&neg, "jacobi is_square(-small)", i);
        /* Since p = 3 mod 4, exactly one of {a, -a} is a square for a != 0. */
        CHECK_T(secp256k1_fe_is_square_var(&a) != secp256k1_fe_is_square_var(&neg),
                "jacobi -1 non-square", i);
    }

    /* All table test vectors (including high-magnitude unnormalized forms). */
    for (i = 0; i < TD_FE_COUNT; i++) {
        load(&a, td_fe_a[i]);
        check_is_square_all(&a, "jacobi is_square(td)", i);
        secp256k1_fe_negate(&neg, &a, 1);
        secp256k1_fe_negate(&neg, &neg, 2);
        CHECK_T(secp256k1_fe_is_square_var(&neg) == secp256k1_fe_is_square_var(&a),
                "jacobi is_square(td unnorm)", i);
    }

    /* Powers of 2 and -2^j across boundary and strided bit positions. */
    secp256k1_fe_set_int(&a, 1);
    for (i = 0; i < BK_FE_K; i++) {
        if (i <= 2 || i >= BK_FE_K - 2 || (i % 13) == 0) {
            check_is_square_all(&a, "jacobi is_square(2^j)", i);
            secp256k1_fe_negate(&neg, &a, 1);
            check_is_square_all(&neg, "jacobi is_square(-2^j)", i);
        }
        secp256k1_fe_add(&a, &a);
        secp256k1_fe_normalize_weak(&a);
    }

    /* Alternating / Fibonacci sequence (high divstep counts). */
    {
        unsigned char pat[BK_FE_BYTES];
        secp256k1_fe cur, prev, next;
        memset(pat, 0x55, BK_FE_BYTES);
        pat[0] &= 0x7f;
        load(&cur, pat);
        memset(pat, 0xAA, BK_FE_BYTES);
        pat[0] &= 0x3f;
        load(&prev, pat);
        for (i = 0; i < 16; i++) {
            check_is_square_all(&cur, "jacobi is_square(fib)", i);
            next = cur;
            secp256k1_fe_add(&next, &prev);
            secp256k1_fe_normalize_weak(&next);
            prev = cur;
            cur = next;
        }
    }

    /* Random differential checks + square/neg-square + Legendre multiplicativity. */
    for (i = 0; i < count; i++) {
        unsigned char buf[BK_FE_BYTES];
        int sa, sb, sab;
        bk_testrand_bytes_test(buf, BK_FE_BYTES);
        secp256k1_fe_set_bytes_mod(&a, buf);
        bk_testrand_bytes_test(buf, BK_FE_BYTES);
        secp256k1_fe_set_bytes_mod(&b, buf);

        if (i < 16) {
            check_is_square_all(&a, "jacobi is_square(rand a)", i);
        }
        secp256k1_fe_sqr(&sq, &a);
        CHECK_T(secp256k1_fe_is_square_var(&sq) == 1, "jacobi is_square(a^2)", i);
        if (!secp256k1_fe_normalizes_to_zero_var(&sq)) {
            secp256k1_fe_negate(&neg, &sq, 1);
            CHECK_T(secp256k1_fe_is_square_var(&neg) == 0, "jacobi is_square(-a^2)", i);
        }

        if (!secp256k1_fe_normalizes_to_zero_var(&a) &&
            !secp256k1_fe_normalizes_to_zero_var(&b)) {
            sa = secp256k1_fe_is_square_var(&a);
            sb = secp256k1_fe_is_square_var(&b);
            secp256k1_fe_mul(&prod, &a, &b);
            sab = secp256k1_fe_is_square_var(&prod);
            CHECK_T(sab == (sa == sb), "jacobi multiplicativity", i);
        }
    }

#if BK_CURVE != 256
    /* Direct jacobi{64,32}_maybe_var checks against the dense group order n. */
    {
#if defined(SECP256K1_WIDEMUL_INT128)
        static const secp256k1_modinv64_modinfo modinfo_n = {
            {BK_MODINV64_N},
            BK_MODINV64_N_INV62
        };
        int n_mod4_sign = 1 - (int)(modinfo_n.modulus.v[0] & 2);
        secp256k1_modinv64_signed62 x;
        int jac;
        memset(&x, 0, sizeof(x));
        x.v[0] = 1;
        jac = secp256k1_jacobi64_maybe_var(&x, &modinfo_n);
        CHECK_T(jac == 0 || jac == 1, "jacobi64(1|n)", 0);
        x = modinfo_n.modulus;
        x.v[0] -= 1;
        jac = secp256k1_jacobi64_maybe_var(&x, &modinfo_n);
        CHECK_T(jac == 0 || jac == n_mod4_sign, "jacobi64(-1|n)", 0);
#elif defined(SECP256K1_WIDEMUL_INT64)
        static const secp256k1_modinv32_modinfo modinfo_n = {
            {BK_MODINV32_N},
            BK_MODINV32_N_INV30
        };
        int n_mod4_sign = 1 - (int)(modinfo_n.modulus.v[0] & 2);
        secp256k1_modinv32_signed30 x;
        int jac;
        memset(&x, 0, sizeof(x));
        x.v[0] = 1;
        jac = secp256k1_jacobi32_maybe_var(&x, &modinfo_n);
        CHECK_T(jac == 0 || jac == 1, "jacobi32(1|n)", 0);
        x = modinfo_n.modulus;
        x.v[0] -= 1;
        jac = secp256k1_jacobi32_maybe_var(&x, &modinfo_n);
        CHECK_T(jac == 0 || jac == n_mod4_sign, "jacobi32(-1|n)", 0);
#endif
    }
#endif
}

#if BK_CURVE != 256
static void sc_load(secp256k1_scalar *r, const unsigned char *b) {
    int over;
    secp256k1_scalar_set_bytes(r, b, &over);
    if (over) {
        fprintf(stderr, "FAIL: scalar test input not below n\n");
        failures++;
    }
}

static int sc_is(const secp256k1_scalar *a, const unsigned char *want) {
    unsigned char got[BK_FE_BYTES];
    secp256k1_scalar_get_bytes(got, a);
    return memcmp(got, want, BK_FE_BYTES) == 0;
}

static void test_scalar(void) {
    int i;
    for (i = 0; i < TD_SC_COUNT; i++) {
        secp256k1_scalar a, b, r, r2;
        int over;
        sc_load(&a, td_sc_a[i]);
        sc_load(&b, td_sc_b[i]);
        CHECK_T(sc_is(&a, td_sc_a[i]), "scalar bytes roundtrip", i);
        secp256k1_scalar_mul(&r, &a, &b);
        CHECK_T(sc_is(&r, td_sc_mul[i]), "scalar mul", i);
        over = secp256k1_scalar_add(&r, &a, &b);
        CHECK_T(sc_is(&r, td_sc_add[i]), "scalar add", i);
        CHECK_T(over == td_sc_add_over[i], "scalar add overflow", i);
        secp256k1_scalar_negate(&r, &a);
        CHECK_T(sc_is(&r, td_sc_neg[i]), "scalar negate", i);
        CHECK_T(secp256k1_scalar_is_high(&a) == td_sc_is_high[i], "scalar is_high", i);
        r = a;
        secp256k1_scalar_cond_negate(&r, 1);
        CHECK_T(sc_is(&r, td_sc_neg[i]), "scalar cond_negate", i);
        secp256k1_scalar_split_lambda(&r, &r2, &a);
        CHECK_T(sc_is(&r, td_sc_split1[i]), "split_lambda r1", i);
        CHECK_T(sc_is(&r2, td_sc_split2[i]), "split_lambda r2", i);
        secp256k1_scalar_split_half(&r, &r2, &a);
        CHECK_T(sc_is(&r, td_sc_half_lo[i]), "split_half lo", i);
        CHECK_T(sc_is(&r2, td_sc_half_hi[i]), "split_half hi", i);

        /* scalar_half: 2 * half(a) == a (and aliased r == a). */
        secp256k1_scalar_half(&r, &a);
        secp256k1_scalar_add(&r2, &r, &r);
        CHECK_T(secp256k1_scalar_eq(&r2, &a), "scalar_half 2*half==a", i);
        r2 = a;
        secp256k1_scalar_half(&r2, &r2);
        CHECK_T(secp256k1_scalar_eq(&r2, &r), "scalar_half aliased", i);

        /* scalar_inverse and scalar_inverse_var: a * inv(a) == 1 (or 0 if a == 0). */
        secp256k1_scalar_inverse(&r, &a);
        secp256k1_scalar_inverse_var(&r2, &a);
        CHECK_T(secp256k1_scalar_eq(&r, &r2), "scalar_inv == scalar_inv_var", i);
        if (secp256k1_scalar_is_zero(&a)) {
            CHECK_T(secp256k1_scalar_is_zero(&r), "scalar_inv(0) == 0", i);
        } else {
            secp256k1_scalar prod;
            secp256k1_scalar_mul(&prod, &a, &r);
            CHECK_T(secp256k1_scalar_is_one(&prod), "a * scalar_inv(a) == 1", i);
        }
        r2 = a;
        secp256k1_scalar_inverse(&r2, &r2);
        CHECK_T(secp256k1_scalar_eq(&r2, &r), "scalar_inv aliased", i);
    }
    /* Crafted and randomized scalar_inverse checks (powers of 2, negations, random). */
    {
        secp256k1_scalar a, neg_a, inv_ct, inv_v, prod;
        uint64_t seed = 0x517cc1b727220a95ULL;
        int j;
        secp256k1_scalar_set_int(&a, 1);
        for (j = 0; j < BK_SC_BITS; j++) {
            secp256k1_scalar_inverse(&inv_ct, &a);
            secp256k1_scalar_inverse_var(&inv_v, &a);
            CHECK_T(secp256k1_scalar_eq(&inv_ct, &inv_v), "scalar_inv pow2 == var", j);
            secp256k1_scalar_mul(&prod, &a, &inv_ct);
            CHECK_T(secp256k1_scalar_is_one(&prod), "scalar_inv pow2 * inv == 1", j);

            secp256k1_scalar_negate(&neg_a, &a);
            secp256k1_scalar_inverse(&inv_ct, &neg_a);
            secp256k1_scalar_inverse_var(&inv_v, &neg_a);
            CHECK_T(secp256k1_scalar_eq(&inv_ct, &inv_v), "scalar_inv -pow2 == var", j);
            secp256k1_scalar_mul(&prod, &neg_a, &inv_ct);
            CHECK_T(secp256k1_scalar_is_one(&prod), "scalar_inv -pow2 * inv == 1", j);

            secp256k1_scalar_add(&a, &a, &a);
        }
        for (j = 0; j < 64; j++) {
            unsigned char buf[BK_FE_BYTES];
            int k, over;
            for (k = 0; k < BK_FE_BYTES; k++) {
                seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
                buf[k] = (unsigned char)(seed >> 56);
            }
            secp256k1_scalar_set_bytes(&a, buf, &over);
            secp256k1_scalar_inverse(&inv_ct, &a);
            secp256k1_scalar_inverse_var(&inv_v, &a);
            CHECK_T(secp256k1_scalar_eq(&inv_ct, &inv_v), "scalar_inv rand == var", j);
            if (!secp256k1_scalar_is_zero(&a)) {
                secp256k1_scalar_mul(&prod, &a, &inv_ct);
                CHECK_T(secp256k1_scalar_is_one(&prod), "scalar_inv rand * inv == 1", j);
            }
        }
    }
    /* scalar_cadd_bit across all valid bit positions with flag 0 and 1. */
    {
        unsigned int bit;
        for (bit = 0; bit < BK_SC_BITS - 1; bit++) {
            secp256k1_scalar s, expect, pow2;
            unsigned int k;
            secp256k1_scalar_set_int(&s, 42);
            secp256k1_scalar_cadd_bit(&s, bit, 0);
            secp256k1_scalar_set_int(&expect, 42);
            CHECK_T(secp256k1_scalar_eq(&s, &expect), "cadd_bit flag=0", bit);

            secp256k1_scalar_cadd_bit(&s, bit, 1);
            secp256k1_scalar_set_int(&pow2, 1);
            for (k = 0; k < bit; k++) {
                secp256k1_scalar_add(&pow2, &pow2, &pow2);
            }
            secp256k1_scalar_add(&expect, &expect, &pow2);
            CHECK_T(secp256k1_scalar_eq(&s, &expect), "cadd_bit flag=1", bit);
        }
        /* Carry propagation across word boundaries. */
        {
            secp256k1_scalar s, expect;
            secp256k1_scalar_set_int(&s, 0);
            for (bit = 0; bit < 128; bit++) {
                secp256k1_scalar_cadd_bit(&s, bit, 1);
            }
            secp256k1_scalar_cadd_bit(&s, 0, 1);
            secp256k1_scalar_set_int(&expect, 0);
            secp256k1_scalar_cadd_bit(&expect, 128, 1);
            CHECK_T(secp256k1_scalar_eq(&s, &expect), "cadd_bit multi-word carry", 0);
        }
    }
    /* scalar_shr_int for shifts 1..15. */
    {
        int n;
        for (i = 0; i < TD_SC_COUNT; i++) {
            secp256k1_scalar a;
            sc_load(&a, td_sc_a[i]);
            for (n = 1; n < 16; n++) {
                secp256k1_scalar s = a, recon, low;
                int ret = secp256k1_scalar_shr_int(&s, n);
                int k;
                recon = s;
                for (k = 0; k < n; k++) {
                    secp256k1_scalar_add(&recon, &recon, &recon);
                }
                secp256k1_scalar_set_int(&low, (unsigned int)ret);
                secp256k1_scalar_add(&recon, &recon, &low);
                CHECK_T(secp256k1_scalar_eq(&recon, &a), "scalar_shr_int", i * 16 + n);
            }
        }
    }
    for (i = 0; i < TD_SC_PARSE_COUNT; i++) {
        secp256k1_scalar r;
        int over;
        secp256k1_scalar_set_bytes(&r, td_sc_parse_in[i], &over);
        CHECK_T(over == td_sc_parse_over[i], "scalar parse overflow", i);
        CHECK_T(sc_is(&r, td_sc_parse_out[i]), "scalar parse reduce", i);
    }
}

static void test_group_bytes(void) {
    secp256k1_ge g = secp256k1_ge_const_g;
    secp256k1_ge inf, p, neg_g;
    secp256k1_gej gj = SECP256K1_GEJ_CONST_INFINITY;
    unsigned char buf[2 * BK_FE_BYTES];
    int i;

    secp256k1_ge_set_infinity(&inf);
    CHECK_T(secp256k1_ge_is_infinity(&inf), "ge_set_infinity", 0);
    CHECK_T(secp256k1_gej_is_infinity(&gj), "GEJ_CONST_INFINITY", 0);
    CHECK_T(secp256k1_ge_is_in_correct_subgroup(&g), "G in correct subgroup", 0);

    secp256k1_ge_to_bytes(buf, &g);
    secp256k1_ge_from_bytes(&p, buf);
    CHECK_T(secp256k1_ge_eq_var(&p, &g), "ge_to/from_bytes G", 0);

    secp256k1_ge_neg(&neg_g, &g);
    secp256k1_ge_to_bytes(buf, &neg_g);
    secp256k1_ge_from_bytes(&p, buf);
    CHECK_T(secp256k1_ge_eq_var(&p, &neg_g), "ge_to/from_bytes -G", 0);

    secp256k1_ge_to_bytes_ext(buf, &inf);
    secp256k1_ge_from_bytes_ext(&p, buf);
    CHECK_T(secp256k1_ge_is_infinity(&p), "ge_to/from_bytes_ext inf", 0);

    secp256k1_gej_set_ge(&gj, &g);
    for (i = 0; i < 8; i++) {
        secp256k1_ge cur, out;
        secp256k1_gej_double_var(&gj, &gj, NULL);
        secp256k1_gej_add_ge_var(&gj, &gj, &g, NULL);
        secp256k1_ge_set_gej_var(&cur, &gj);
        secp256k1_ge_to_bytes_ext(buf, &cur);
        secp256k1_ge_from_bytes_ext(&out, buf);
        CHECK_T(secp256k1_ge_eq_var(&cur, &out), "ge_to/from_bytes_ext pt", i);
    }

    /* Checked untrusted storage decoding: valid G succeeds; all-0xff, top-bit-set
     * (x | 2^K, y | 2^K), and modular aliases (x + p, y + p < 2^K) must return 0
     * cleanly in both release and VERIFY builds. */
    {
        secp256k1_ge_storage s_orig, s_bad;
        secp256k1_ge pt_small, out_pt;
        secp256k1_fe fx;
        unsigned char raw[2 * BK_FE_BYTES];
        int k;

        secp256k1_ge_to_bytes(raw, &g);
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 1 && secp256k1_ge_eq_var(&out_pt, &g), "ge_from_bytes_checked G", 0);

        memset(raw, 0xff, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked 0xff", 0);

        secp256k1_ge_to_storage(&s_orig, &g);
        s_bad = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
        s_bad.x.n[BK_FE_WORDS - 1] |= ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1)));
#else
        s_bad.x.n[BK_FE_WORDS - 1] |= ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1)));
#endif
        memcpy(raw, &s_bad, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked x|2^K", 0);

        s_bad = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
        s_bad.y.n[BK_FE_WORDS - 1] |= ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1)));
#else
        s_bad.y.n[BK_FE_WORDS - 1] |= ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1)));
#endif
        memcpy(raw, &s_bad, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked y|2^K", 0);

        /* Find a valid on-curve point with tiny x < BK_FE_C so x + p < 2^K. */
        for (k = 1; k < 64; k++) {
            secp256k1_fe_set_int_unchecked(&fx, k);
            if (secp256k1_ge_set_xo_var(&pt_small, &fx, 0)) {
                secp256k1_fe_normalize_var(&pt_small.x);
                secp256k1_fe_normalize_var(&pt_small.y);
                break;
            }
        }
        CHECK_T(k < 64, "find small-x point", 0);
        secp256k1_ge_to_storage(&s_orig, &pt_small);
        /* Construct x + p in storage words: since p = 2^K - C, x + p = (2^K - 1) - (C - 1 - x). */
        s_bad = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
        for (k = 0; k < BK_FE_WORDS - 1; k++) s_bad.x.n[k] = 0xffffffffUL;
        s_bad.x.n[BK_FE_WORDS - 1] = ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1))) - 1;
        s_bad.x.n[0] -= (uint32_t)(BK_FE_C - 1 - s_orig.x.n[0]);
#else
        for (k = 0; k < BK_FE_WORDS - 1; k++) s_bad.x.n[k] = UINT64_MAX;
        s_bad.x.n[BK_FE_WORDS - 1] = ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1))) - 1;
        s_bad.x.n[0] -= (uint64_t)(BK_FE_C - 1 - s_orig.x.n[0]);
#endif
        memcpy(raw, &s_bad, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked x+p alias", 0);

        /* Also test exact y == p and y == p + 1 (non-canonical y < 2^K). */
        s_bad = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
        for (k = 0; k < BK_FE_WORDS - 1; k++) s_bad.y.n[k] = 0xffffffffUL;
        s_bad.y.n[BK_FE_WORDS - 1] = ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1))) - 1;
        s_bad.y.n[0] -= (uint32_t)(BK_FE_C - 1);
#else
        for (k = 0; k < BK_FE_WORDS - 1; k++) s_bad.y.n[k] = UINT64_MAX;
        s_bad.y.n[BK_FE_WORDS - 1] = ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1))) - 1;
        s_bad.y.n[0] -= (uint64_t)(BK_FE_C - 1);
#endif
        memcpy(raw, &s_bad, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked y==p", 0);
        s_bad.y.n[0] += 1;
        memcpy(raw, &s_bad, sizeof(raw));
        CHECK_T(bk_ge_from_bytes_checked(&out_pt, raw) == 0, "ge_from_bytes_checked y==p+1", 0);
    }

    /* secp256k1_gej_double must accept full group.h bounds: mag(z)=1 (limbs up to 2*M)
     * and mag(y)=4 (limbs up to 8*M) without violating bk_fe_mul_low preconditions. */
    {
        secp256k1_gej a, d1, d2;
        secp256k1_ge g1, g2;
        secp256k1_fe z_hi, y_hi;
        secp256k1_gej_set_ge(&a, &g);
        secp256k1_gej_double_var(&d1, &a, NULL);
        secp256k1_ge_set_gej_var(&g1, &d1);

        /* Z = get_bounds(1) (non-zero, mag 1, limbs = 2*M), X = G.x * Z^2,
         * Y = 8*p - (G.y * Z^3) -> rescale so (X, Y, Z) represents -G (so 2*(-G) == -(2*G)),
         * or negate twice to represent +G with mag(y) == 4 and limbs ~ 8*M. */
        secp256k1_fe_get_bounds(&z_hi, 1);
        secp256k1_fe_sqr(&a.x, &z_hi);           /* Z^2 */
        secp256k1_fe_mul(&y_hi, &a.x, &z_hi);    /* Z^3 */
        secp256k1_fe_mul(&a.x, &a.x, &g.x);      /* G.x * Z^2 (mag 1) */
        secp256k1_fe_mul(&y_hi, &y_hi, &g.y);    /* G.y * Z^3 (mag 1) */
        secp256k1_fe_negate(&y_hi, &y_hi, 1);    /* -G.y * Z^3 (mag 2) */
        secp256k1_fe_negate(&y_hi, &y_hi, 3);    /* +G.y * Z^3 (mag 4, limbs ~ 8*M) */
        a.y = y_hi;
        a.z = z_hi;
        a.infinity = 0;
        secp256k1_gej_double(&d2, &a);
        secp256k1_ge_set_gej_var(&g2, &d2);
        CHECK_T(secp256k1_ge_eq_var(&g1, &g2), "gej_double high-limb z(mag1) y(mag4)", 0);
    }
}
#endif

static void random_fe_test(secp256k1_fe *r) {
    unsigned char b[BK_FE_BYTES];
    bk_testrand_bytes_test(b, sizeof(b));
    secp256k1_fe_set_bytes_mod(r, b);
}

static void random_fe_non_zero(secp256k1_fe *r) {
    do {
        random_fe_test(r);
    } while (secp256k1_fe_normalizes_to_zero_var(r));
}

/* Randomized field algebraic identities, magnitude stress, and comparison tests
 * modeled on upstream libsecp256k1 src/tests.c. */
static void test_field_random(int count) {
    int i;
    secp256k1_fe one;
    secp256k1_fe_set_int(&one, 1);

    for (i = 0; i < count; i++) {
        secp256k1_fe a, b, c, lhs, rhs, t1, t2, inv1, inv2, sq, rt;
        unsigned char ba[BK_FE_BYTES], bb[BK_FE_BYTES];
        int cmp_ab, cmp_ba, cmp_aa, mem_cmp, sr;

        random_fe_test(&a);
        random_fe_test(&b);
        random_fe_test(&c);

        /* Comparison consistency with normalized big-endian bytes (including == 0). */
        secp256k1_fe_normalize_var(&a);
        secp256k1_fe_normalize_var(&b);
        secp256k1_fe_get_bytes(ba, &a);
        secp256k1_fe_get_bytes(bb, &b);
        cmp_ab = secp256k1_fe_cmp_var(&a, &b);
        cmp_ba = secp256k1_fe_cmp_var(&b, &a);
        cmp_aa = secp256k1_fe_cmp_var(&a, &a);
        mem_cmp = memcmp(ba, bb, BK_FE_BYTES);
        CHECK_T(cmp_aa == 0, "rand fe cmp self", i);
        CHECK_T(cmp_ab == -cmp_ba, "rand fe cmp antisym", i);
        CHECK_T((cmp_ab < 0) == (mem_cmp < 0) && (cmp_ab > 0) == (mem_cmp > 0), "rand fe cmp bytes", i);

        /* Distributivity: (a + b) * c == a * c + b * c, using unnormalized inputs. */
        t1 = a;
        secp256k1_fe_add(&t1, &b);
        secp256k1_fe_mul(&lhs, &t1, &c);
        secp256k1_fe_mul(&t1, &a, &c);
        secp256k1_fe_mul(&t2, &b, &c);
        rhs = t1;
        secp256k1_fe_add(&rhs, &t2);
        CHECK_T(secp256k1_fe_equal(&lhs, &rhs), "rand fe distrib", i);

        /* Squaring identity: (a + b)^2 == a^2 + 2*a*b + b^2. */
        t1 = a;
        secp256k1_fe_add(&t1, &b);
        secp256k1_fe_sqr(&lhs, &t1);
        secp256k1_fe_sqr(&rhs, &a);
        secp256k1_fe_mul(&t1, &a, &b);
        secp256k1_fe_mul_int(&t1, 2);
        secp256k1_fe_add(&rhs, &t1);
        secp256k1_fe_sqr(&t2, &b);
        secp256k1_fe_add(&rhs, &t2);
        CHECK_T(secp256k1_fe_equal(&lhs, &rhs), "rand fe sqr identity", i);

        /* Half: fe_half(a + a) == a. */
        t1 = a;
        secp256k1_fe_add(&t1, &a);
        secp256k1_fe_half(&t1);
        CHECK_T(secp256k1_fe_equal(&a, &t1), "rand fe half", i);

        /* Magnitude accumulation & negation stress: add a 15 times (mag 15),
         * negate (mag 16), add back 15*a (mag 31 <= 32) -> 0. */
        {
            secp256k1_fe acc = a, neg_acc;
            int k;
            for (k = 1; k < 15; k++) {
                secp256k1_fe_add(&acc, &a);
            }
            secp256k1_fe_negate(&neg_acc, &acc, 15);
            secp256k1_fe_add(&neg_acc, &acc);
            CHECK_T(secp256k1_fe_normalizes_to_zero(&neg_acc), "rand fe mag15 zero", i);
            CHECK_T(secp256k1_fe_normalizes_to_zero_var(&neg_acc), "rand fe mag15 zero var", i);
        }

        /* Constant-time vs var-time inversion on random non-zero elements. */
        random_fe_non_zero(&a);
        secp256k1_fe_inv(&inv1, &a);
        secp256k1_fe_inv_var(&inv2, &a);
        CHECK_T(secp256k1_fe_equal(&inv1, &inv2), "rand fe inv == inv_var", i);
        secp256k1_fe_mul(&t1, &a, &inv1);
        CHECK_T(secp256k1_fe_equal(&t1, &one), "rand fe a*inv==1", i);

        /* Square root of a^2 is +-a; -a^2 is non-square (since p = 3 mod 4). */
        secp256k1_fe_sqr(&sq, &a);
        sr = secp256k1_fe_sqrt(&rt, &sq);
        CHECK_T(sr == 1, "rand fe sqrt(a^2) ok", i);
        secp256k1_fe_sqr(&t1, &rt);
        CHECK_T(secp256k1_fe_equal(&t1, &sq), "rand fe sqrt^2 == sq", i);
        secp256k1_fe_negate(&t2, &sq, 1);
        CHECK_T(secp256k1_fe_sqrt(&rt, &t2) == 0, "rand fe sqrt(-a^2) == 0", i);

        /* cmov and storage round-trip. */
        t1 = a;
        secp256k1_fe_cmov(&t1, &b, 0);
        CHECK_T(secp256k1_fe_equal(&t1, &a), "rand fe cmov 0", i);
        secp256k1_fe_cmov(&t1, &b, 1);
        CHECK_T(secp256k1_fe_equal(&t1, &b), "rand fe cmov 1", i);
    }
}

#if BK_CURVE != 256
static void random_scalar_test(secp256k1_scalar *r) {
    unsigned char b[BK_FE_BYTES];
    bk_testrand_bytes_test(b, sizeof(b));
    secp256k1_scalar_set_bytes(r, b, NULL);
}

static void random_scalar_nonzero(secp256k1_scalar *r) {
    do {
        random_scalar_test(r);
    } while (secp256k1_scalar_is_zero(r));
}

static void test_scalar_random(int count) {
    static const uint64_t lam_w[BK_SC_WORDS] = BK_SC_LAMBDA;
    secp256k1_scalar lam, one;
    int i, w;

    for (w = 0; w < BK_SC_WORDS; w++) {
        lam.d[w] = lam_w[w];
    }
    secp256k1_scalar_set_int(&one, 1);

    for (i = 0; i < count; i++) {
        secp256k1_scalar a, b, c, lhs, rhs, t1, t2, inv1, inv2, r1, r2;
        unsigned char buf[BK_FE_BYTES];
        int over = 0;

        random_scalar_test(&a);
        random_scalar_test(&b);
        random_scalar_test(&c);

        /* Distributivity: (a + b) * c == a*c + b*c. */
        secp256k1_scalar_add(&t1, &a, &b);
        secp256k1_scalar_mul(&lhs, &t1, &c);
        secp256k1_scalar_mul(&t1, &a, &c);
        secp256k1_scalar_mul(&t2, &b, &c);
        secp256k1_scalar_add(&rhs, &t1, &t2);
        CHECK_T(secp256k1_scalar_eq(&lhs, &rhs), "rand sc distrib", i);

        /* Round-trip get_bytes / set_bytes with zero overflow. */
        secp256k1_scalar_get_bytes(buf, &a);
        secp256k1_scalar_set_bytes(&t1, buf, &over);
        CHECK_T(over == 0 && secp256k1_scalar_eq(&t1, &a), "rand sc bytes roundtrip", i);

        /* Half and cond_negate (flag = 0 and flag = 1). */
        secp256k1_scalar_add(&t1, &a, &a);
        secp256k1_scalar_half(&t2, &t1);
        CHECK_T(secp256k1_scalar_eq(&t2, &a), "rand sc half(2a)==a", i);
        t1 = a;
        CHECK_T(secp256k1_scalar_cond_negate(&t1, 0) == 1, "rand sc cond_negate(0) ret", i);
        CHECK_T(secp256k1_scalar_eq(&t1, &a), "rand sc cond_negate(0) val", i);
        CHECK_T(secp256k1_scalar_cond_negate(&t1, 1) == -1, "rand sc cond_negate(1) ret", i);
        secp256k1_scalar_add(&t2, &t1, &a);
        CHECK_T(secp256k1_scalar_is_zero(&t2), "rand sc cond_negate(1) val", i);

        /* is_high symmetry for non-zero scalars, and inv == inv_var. */
        random_scalar_nonzero(&a);
        secp256k1_scalar_negate(&t1, &a);
        CHECK_T(secp256k1_scalar_is_high(&a) != secp256k1_scalar_is_high(&t1), "rand sc is_high symmetry", i);

        secp256k1_scalar_inverse(&inv1, &a);
        secp256k1_scalar_inverse_var(&inv2, &a);
        CHECK_T(secp256k1_scalar_eq(&inv1, &inv2), "rand sc inv == inv_var", i);
        secp256k1_scalar_mul(&t1, &a, &inv1);
        CHECK_T(secp256k1_scalar_eq(&t1, &one), "rand sc a*inv==1", i);

        /* 2D GLV split: r1 + r2*lambda == a (mod n). */
        secp256k1_scalar_split_lambda(&r1, &r2, &a);
        secp256k1_scalar_mul(&t1, &r2, &lam);
        secp256k1_scalar_add(&t1, &t1, &r1);
        CHECK_T(secp256k1_scalar_eq(&t1, &a), "rand sc split_lambda", i);

        /* Bit extraction consistency: get_bits_limb32 (within one 32-bit limb) vs get_bits_var. */
        {
            unsigned int limb = (unsigned int)bk_testrand_int((BK_SC_BITS - 1) / 32);
            unsigned int cnt = 1U + (unsigned int)bk_testrand_int(15);
            unsigned int off = limb * 32U + (unsigned int)bk_testrand_int(33U - cnt);
            unsigned int b1 = secp256k1_scalar_get_bits_limb32(&a, off, cnt);
            unsigned int b2 = secp256k1_scalar_get_bits_var(&a, off, cnt);
            CHECK_T(b1 == b2, "rand sc get_bits eq", i);
        }
    }
}
#endif

int main(int argc, char **argv) {
    int count = bk_testrand_parse_iters(argc, argv, 64);
    bk_testrand_init(argc > 2 ? argv[2] : NULL);

    test_field();
    test_fe_is_square_jacobi(count);
    test_field_random(count);
#if BK_CURVE != 256
    test_scalar();
    test_scalar_random(count);
    test_group_bytes();
#endif
    if (failures) {
        fprintf(stderr, "%s: %d failures\n", CURVE_NAME, failures);
        return 1;
    }
    printf("%s: all tests passed\n", CURVE_NAME);
    return 0;
}
