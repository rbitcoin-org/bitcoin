/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Unit tests for one curve, selected with -DBK_CURVE=383|511|256. Expected
 * values come from bk/tools/gen_testdata.py (Python integers). */

#include <stdio.h>
#include <string.h>

#include "bk_curve.h"
#include "field_impl.h"
#if BK_CURVE != 256
#include "scalar_impl.h"
#endif

#if BK_CURVE == 383
#include "testdata/bk383.h"
#define CURVE_NAME "bk383"
#elif BK_CURVE == 511 && defined(BK_FE_8X64)
#include "testdata/bk511_8x64.h"
#ifdef BK_FE8_ASM
#define CURVE_NAME "bk511 (8x64 asm)"
#else
#define CURVE_NAME "bk511 (8x64 C)"
#endif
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

#ifdef BK_FE_8X64
/* Loads 64 big-endian bytes as raw words, without the < p check, as a
 * non-normalized magnitude-1 value. */
static void fe8_load_raw(secp256k1_fe *r, const unsigned char *b) {
    int i, j;
    for (i = 0; i < 8; i++) {
        uint64_t v = 0;
        for (j = 0; j < 8; j++) v = (v << 8) | b[8 * (7 - i) + j];
        r->n[i] = v;
    }
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
#endif
}

static void test_fe8_whitebox(void) {
    unsigned char ones[64];
    secp256k1_fe a, b, r, zero;
    int i;
    memset(ones, 0xff, 64);
    secp256k1_fe_set_int(&zero, 0);
    /* p and 2p are below 2^512 and must behave as zero. */
    for (i = 0; i < 2; i++) {
        fe8_load_raw(&a, td_fe8_zeros[i]);
        CHECK_T(secp256k1_fe_normalizes_to_zero(&a), "p / 2p normalizes_to_zero", i);
        CHECK_T(secp256k1_fe_normalizes_to_zero_var(&a), "p / 2p normalizes_to_zero_var", i);
        CHECK_T(secp256k1_fe_equal(&a, &zero), "p / 2p equal to 0", i);
        r = a;
        secp256k1_fe_normalize(&r);
        CHECK_T(secp256k1_fe_is_zero(&r), "p / 2p normalize", i);
        secp256k1_fe_negate(&r, &a, 1);
        CHECK_T(secp256k1_fe_normalizes_to_zero(&r), "negate p / 2p", i);
    }
    /* Reductions whose second fold carries. */
    for (i = 0; i < TD_FE8_FOLD_COUNT; i++) {
        fe8_load_raw(&a, ones);
        fe8_load_raw(&b, td_fe8_fold_b[i]);
        secp256k1_fe_mul(&r, &a, &b);
        CHECK_T(fe_is(&r, td_fe8_fold_r[i]), "mul with a second fold carry", i);
    }
}
#endif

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
    }
#ifdef BK_FE_8X64
    test_fe8_whitebox();
#endif
    {
        int i;
        for (i = 0; i < TD_FE_REJECT_COUNT; i++) {
            secp256k1_fe r;
            CHECK_T(!secp256k1_fe_set_bytes_limit(&r, td_fe_reject[i]), "reject >= p", i);
        }
    }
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
    }
    for (i = 0; i < TD_SC_PARSE_COUNT; i++) {
        secp256k1_scalar r;
        int over;
        secp256k1_scalar_set_bytes(&r, td_sc_parse_in[i], &over);
        CHECK_T(over == td_sc_parse_over[i], "scalar parse overflow", i);
        CHECK_T(sc_is(&r, td_sc_parse_out[i]), "scalar parse reduce", i);
    }
}
#endif

int main(void) {
    if (!bk_fe_cpu_supported()) {
        printf("%s: skipped (this CPU lacks the BMI2/ADX instructions this build uses)\n", CURVE_NAME);
        return 0;
    }
    test_field();
#if BK_CURVE != 256
    test_scalar();
#endif
    if (failures) {
        fprintf(stderr, "%s: %d failures\n", CURVE_NAME, failures);
        return 1;
    }
    printf("%s: all tests passed\n", CURVE_NAME);
    return 0;
}
