/***********************************************************************
 * Copyright (c) 2016 Andrew Poelstra                                  *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Exhaustive group-law and real-curve algebraic boundary tests for bk383/bk511.
 *
 * Part 1 constructs a true prime-order q = 19 subgroup on an a = 0 sextic
 * twist (y^2 = x^3 + B_ex) over the real bk383/bk511 field F_p and verifies
 * every pair (i, j) in [0..18]^2 (361 pairs, with both z = 1 and non-trivial
 * Jacobian z rescales) across all group-law primitives: addition, doubling,
 * negation, endomorphism, equality, cmov, storage, global-z table conversion,
 * batch Jacobian->affine conversion, and byte serialization. (Because the
 * scalar arithmetic is fixed mod n, Part 1 is exhaustive for the group law.)
 *
 * Part 2 verifies ecmult, ecmult_const, ecmult_const_xonly, ecmult_gen,
 * ecmult_multi_var (Strauss, Pippenger, equal/distinct points, scratch == NULL),
 * and every public module over a 17-element algebraic boundary scalar basis
 * (0, +-1..+-5, +-lambda, +-2*lambda, (n-1)/2, (n+1)/2), plus bit-boundary
 * scalars 2^b and 2^b - 1 (b = 0..BK_SC_BITS) across ecmult_gen, ecmult_const,
 * ecmult_const_xonly, and ecmult on the real bk383/bk511 curve.
 */

#ifdef EXHAUSTIVE_TEST_ORDER
#include "tests_exhaustive_order_impl.h"
#else

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bk_impl.h"

static int failures = 0;

static void check_fail(const char *msg, int idx, int line) {
    fprintf(stderr, "FAIL: %s (idx %d) at %s:%d\n", msg, idx, __FILE__, line);
    failures++;
}

#define CHECK_EX(cond, msg, idx) do { \
    if (!(cond)) { \
        check_fail((msg), (idx), __LINE__); \
        if (failures >= 20) { \
            fprintf(stderr, "Aborting after 20 failures.\n"); \
            exit(EXIT_FAILURE); \
        } \
    } \
} while (0)

#define EXHAUSTIVE_SUBGROUP_ORDER 19

#if BK_CURVE == 383
/* Sextic twist y^2 = x^3 + 7 over F_{2^383 - 1694677}: odd curve order
 * divisible by prime q = 19 with endomorphism eigenvalue lambda_19 = 11. */
#define EXHAUSTIVE_TWIST_B 7
#define EXHAUSTIVE_LAMBDA_Q 11
static const unsigned char exhaustive_gx_bytes[48] = {
    0x03, 0x87, 0xda, 0xc4, 0xec, 0x40, 0x17, 0x86, 0x4c, 0x40, 0x28, 0xee,
    0xd1, 0x97, 0xdc, 0x6a, 0x0f, 0x49, 0xb0, 0x19, 0x8c, 0x36, 0x5e, 0x8d,
    0xb3, 0xd1, 0xa7, 0x57, 0x31, 0x51, 0xd9, 0x71, 0x5e, 0xd7, 0x4b, 0x36,
    0xb9, 0x4f, 0x47, 0xca, 0x8f, 0x06, 0xae, 0x3b, 0x75, 0xa2, 0x25, 0x43
};
static const unsigned char exhaustive_gy_bytes[48] = {
    0x08, 0x9e, 0xe0, 0x47, 0x08, 0x90, 0x8a, 0x7b, 0xe8, 0xe3, 0x1f, 0xc1,
    0x09, 0x7d, 0x0f, 0x38, 0x1b, 0x55, 0xb1, 0x05, 0x96, 0x08, 0xad, 0xdd,
    0xc9, 0x15, 0x91, 0x4d, 0xdc, 0x57, 0xaa, 0xf8, 0xc0, 0x95, 0x2d, 0xa2,
    0x14, 0x5e, 0x5c, 0xa9, 0x57, 0x89, 0x96, 0xb7, 0x79, 0x2f, 0x5f, 0xfc
};
#elif BK_CURVE == 511
/* Sextic twist y^2 = x^3 + 9 over F_{2^511 - 66464101}: odd curve order
 * divisible by prime q = 19 with endomorphism eigenvalue lambda_19 = 7. */
#define EXHAUSTIVE_TWIST_B 9
#define EXHAUSTIVE_LAMBDA_Q 7
static const unsigned char exhaustive_gx_bytes[64] = {
    0x62, 0x71, 0xac, 0xe3, 0x29, 0x0b, 0x33, 0xba, 0x08, 0x2a, 0x19, 0x83,
    0x8f, 0xb9, 0x64, 0x64, 0x3e, 0x98, 0x98, 0xcc, 0x10, 0x6c, 0x74, 0xe9,
    0x63, 0x51, 0x6d, 0x52, 0x79, 0xab, 0x0d, 0x44, 0xe0, 0xfb, 0xfa, 0x17,
    0x69, 0xd8, 0xf0, 0x72, 0x3e, 0x9c, 0x18, 0x7f, 0x91, 0x45, 0x20, 0xe1,
    0xb7, 0x39, 0xd2, 0x1a, 0x62, 0xc0, 0x03, 0xf7, 0x55, 0xba, 0xa6, 0xa1,
    0x4d, 0x48, 0x15, 0x79
};
static const unsigned char exhaustive_gy_bytes[64] = {
    0x06, 0x44, 0xdd, 0x6b, 0x1c, 0xa9, 0xe0, 0x52, 0xb9, 0x44, 0xba, 0x68,
    0xff, 0xe0, 0xd7, 0x41, 0xb5, 0xa8, 0xb7, 0xcb, 0x59, 0x34, 0x76, 0x47,
    0x5c, 0xf4, 0xf3, 0x36, 0xc5, 0x96, 0x6c, 0x99, 0x61, 0x1f, 0x98, 0x8c,
    0xff, 0x27, 0x65, 0x5e, 0x85, 0x0d, 0x76, 0xfe, 0xc8, 0x4a, 0x23, 0xef,
    0x5b, 0xcf, 0xdf, 0x6e, 0x3e, 0x3f, 0x65, 0xa2, 0x58, 0x38, 0x80, 0x10,
    0x53, 0x6a, 0x8f, 0xf8
};
#else
#error "tests_exhaustive requires BK_CURVE 383 or 511"
#endif

static void make_deterministic_fe(secp256k1_fe *r, unsigned int seed) {
    unsigned char buf[BK_L];
    size_t i;
    for (i = 0; i < BK_L; i++) {
        buf[i] = (unsigned char)((seed * 73U + (unsigned int)i * 31U + 17U) & 0xffU);
    }
    buf[0] &= 0x3f;
    secp256k1_fe_set_bytes_mod(r, buf);
    secp256k1_fe_normalize_var(r);
    if (secp256k1_fe_is_zero(r)) {
        secp256k1_fe_set_int(r, 1);
    }
}

/* Part 1: Full exhaustive 19 x 19 subgroup verification on y^2 = x^3 + B_ex. */
static void test_exhaustive_subgroup(int rescale_z) {
    secp256k1_ge group[EXHAUSTIVE_SUBGROUP_ORDER];
    secp256k1_gej groupj[EXHAUSTIVE_SUBGROUP_ORDER];
    secp256k1_ge g_ex;
    secp256k1_fe gx, gy, lhs, rhs;
    int i, j;

    CHECK_EX(secp256k1_fe_set_bytes_limit(&gx, exhaustive_gx_bytes) == 1, "ex gx", 0);
    CHECK_EX(secp256k1_fe_set_bytes_limit(&gy, exhaustive_gy_bytes) == 1, "ex gy", 0);
    secp256k1_fe_sqr(&lhs, &gy);
    secp256k1_fe_sqr(&rhs, &gx);
    secp256k1_fe_mul(&rhs, &rhs, &gx);
    secp256k1_fe_add_int(&rhs, EXHAUSTIVE_TWIST_B);
    CHECK_EX(secp256k1_fe_equal(&lhs, &rhs) == 1, "ex G_19 on twist curve", 0);
    secp256k1_ge_set_xy(&g_ex, &gx, &gy);

    /* Generate the full order-19 group and verify 19 * G_19 == O. */
    secp256k1_gej_set_infinity(&groupj[0]);
    secp256k1_ge_set_infinity(&group[0]);
    for (i = 1; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
        secp256k1_gej_add_ge(&groupj[i], &groupj[i - 1], &g_ex);
        secp256k1_ge_set_gej(&group[i], &groupj[i]);
        CHECK_EX(!secp256k1_ge_is_infinity(&group[i]), "ex group[i] finite", i);
        CHECK_EX(!secp256k1_gej_is_infinity(&groupj[i]), "ex groupj[i] finite", i);
        if (rescale_z) {
            secp256k1_fe z;
            make_deterministic_fe(&z, (unsigned int)(i + 5));
            secp256k1_gej_rescale(&groupj[i], &z);
        }
    }
    {
        secp256k1_gej wrap;
        secp256k1_gej_add_ge(&wrap, &groupj[EXHAUSTIVE_SUBGROUP_ORDER - 1], &g_ex);
        CHECK_EX(secp256k1_gej_is_infinity(&wrap), "ex 19*G == O", 0);
    }

    /* Exhaustive endomorphism check: ge_mul_lambda(group[i]) == group[i*lambda mod 19]. */
    for (i = 0; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
        secp256k1_ge res;
        secp256k1_ge_mul_lambda(&res, &group[i]);
        CHECK_EX(secp256k1_ge_eq_var(&res, &group[(i * EXHAUSTIVE_LAMBDA_Q) % EXHAUSTIVE_SUBGROUP_ORDER]),
                 "ex endomorphism", i);
    }

    /* Exhaustive addition across all 19 x 19 pairs. */
    for (j = 0; j < EXHAUSTIVE_SUBGROUP_ORDER; j++) {
        secp256k1_fe fe_inv;
        if (j == 0) {
            /* Infinity has no invertible Z; supply a defined dummy for add_zinv_var. */
            secp256k1_fe_set_int(&fe_inv, 1);
        } else {
            secp256k1_fe_inv(&fe_inv, &groupj[j].z);
        }
        for (i = 0; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
            secp256k1_ge zless;
            secp256k1_gej tmp;
            secp256k1_fe rzr, expected_z;
            int sum = (i + j) % EXHAUSTIVE_SUBGROUP_ORDER;

            /* add_var (rzr must be NULL when a is infinity) */
            secp256k1_gej_add_var(&tmp, &groupj[i], &groupj[j], i ? &rzr : NULL);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmp, &group[sum]), "ex add_var", i * 100 + j);
            if (i != 0) {
                if (sum != 0) {
                    secp256k1_fe_mul(&expected_z, &groupj[i].z, &rzr);
                    CHECK_EX(secp256k1_fe_equal(&tmp.z, &expected_z), "ex add_var rzr", i * 100 + j);
                } else {
                    CHECK_EX(secp256k1_fe_normalizes_to_zero_var(&rzr), "ex add_var rzr zero", i * 100 + j);
                }
            }

            /* add_ge (constant-time complete addition for non-infinity b) */
            if (j > 0) {
                secp256k1_gej_add_ge(&tmp, &groupj[i], &group[j]);
                CHECK_EX(secp256k1_gej_eq_ge_var(&tmp, &group[sum]), "ex add_ge", i * 100 + j);
            }

            /* add_ge_var (rzr must be NULL when a is infinity) */
            secp256k1_gej_add_ge_var(&tmp, &groupj[i], &group[j], i ? &rzr : NULL);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmp, &group[sum]), "ex add_ge_var", i * 100 + j);
            if (i != 0) {
                if (sum != 0) {
                    secp256k1_fe_mul(&expected_z, &groupj[i].z, &rzr);
                    CHECK_EX(secp256k1_fe_equal(&tmp.z, &expected_z), "ex add_ge_var rzr", i * 100 + j);
                } else {
                    CHECK_EX(secp256k1_fe_normalizes_to_zero_var(&rzr), "ex add_ge_var rzr zero", i * 100 + j);
                }
            }

            /* add_zinv_var */
            if (secp256k1_gej_is_infinity(&groupj[j])) {
                secp256k1_ge_set_infinity(&zless);
            } else {
                secp256k1_ge_set_xy(&zless, &groupj[j].x, &groupj[j].y);
            }
            secp256k1_gej_add_zinv_var(&tmp, &groupj[i], &zless, &fe_inv);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmp, &group[sum]), "ex add_zinv_var", i * 100 + j);
        }
    }

    /* Exhaustive doubling, negation, equality, cmov, storage, and serialization. */
    for (i = 0; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
        secp256k1_gej tmpj, cmovj;
        secp256k1_ge tmpg;
        secp256k1_fe rzr, expected_z, zinv;
        unsigned char buf[2 * BK_L];
        int dbl = (2 * i) % EXHAUSTIVE_SUBGROUP_ORDER;
        int other = (i + 1) % EXHAUSTIVE_SUBGROUP_ORDER;

        secp256k1_gej_double(&tmpj, &groupj[i]);
        CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[dbl]), "ex double", i);
        CHECK_EX(secp256k1_gej_eq_var(&tmpj, &groupj[dbl]), "ex gej_eq_var eq", i);
        CHECK_EX(!secp256k1_gej_eq_var(&tmpj, &groupj[(dbl + 1) % EXHAUSTIVE_SUBGROUP_ORDER]), "ex gej_eq_var neq", i);

        secp256k1_gej_double_var(&tmpj, &groupj[i], &rzr);
        CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[dbl]), "ex double_var", i);
        if (i != 0) {
            secp256k1_fe_mul(&expected_z, &groupj[i].z, &rzr);
            CHECK_EX(secp256k1_fe_equal(&tmpj.z, &expected_z), "ex double_var rzr", i);
        }

        /* ge_set_gej_var and ge_set_gej_zinv */
        tmpj = groupj[i];
        secp256k1_ge_set_gej_var(&tmpg, &tmpj);
        CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[i]), "ex set_gej_var", i);
        if (i > 0) {
            secp256k1_fe_inv(&zinv, &groupj[i].z);
            secp256k1_ge_set_gej_zinv(&tmpg, &groupj[i], &zinv);
            CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[i]), "ex set_gej_zinv", i);
        }

        /* gej_cmov (flag = 0 preserves, flag = 1 overwrites) */
        cmovj = groupj[i];
        secp256k1_gej_cmov(&cmovj, &groupj[other], 0);
        CHECK_EX(secp256k1_gej_eq_var(&cmovj, &groupj[i]), "ex gej_cmov 0", i);
        secp256k1_gej_cmov(&cmovj, &groupj[other], 1);
        CHECK_EX(secp256k1_gej_eq_var(&cmovj, &groupj[other]), "ex gej_cmov 1", i);

        /* ge_neg and gej_neg (including infinity at i == 0) */
        {
            int neg_i = i ? (EXHAUSTIVE_SUBGROUP_ORDER - i) : 0;
            secp256k1_ge_neg(&tmpg, &group[i]);
            CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[neg_i]), "ex ge_neg", i);
            secp256k1_gej_neg(&tmpj, &groupj[i]);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[neg_i]), "ex gej_neg", i);
        }

        if (i > 0) {
            secp256k1_ge_storage st, st_other;
            int other_fin = (i % (EXHAUSTIVE_SUBGROUP_ORDER - 1)) + 1;

            secp256k1_ge_to_storage(&st, &group[i]);
            secp256k1_ge_to_storage(&st_other, &group[other_fin]);
            secp256k1_ge_storage_cmov(&st, &st_other, 0);
            secp256k1_ge_from_storage(&tmpg, &st);
            CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[i]), "ex storage cmov 0", i);
            secp256k1_ge_storage_cmov(&st, &st_other, 1);
            secp256k1_ge_from_storage(&tmpg, &st);
            CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[other_fin]), "ex storage cmov 1", i);

            secp256k1_ge_to_bytes(buf, &group[i]);
            secp256k1_ge_from_bytes(&tmpg, buf);
            CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[i]), "ex ge bytes", i);
        }
        secp256k1_ge_to_bytes_ext(buf, &group[i]);
        secp256k1_ge_from_bytes_ext(&tmpg, buf);
        CHECK_EX(secp256k1_ge_eq_var(&tmpg, &group[i]), "ex ge bytes_ext", i);
    }

    /* Batch Jacobian->affine conversions (CT, var, and ge_table_set_globalz). */
    {
        secp256k1_ge out_ct[EXHAUSTIVE_SUBGROUP_ORDER - 1];
        secp256k1_ge out_var[EXHAUSTIVE_SUBGROUP_ORDER];
        secp256k1_ge tbl[EXHAUSTIVE_SUBGROUP_ORDER - 1];
        secp256k1_fe zr[EXHAUSTIVE_SUBGROUP_ORDER - 1];
        secp256k1_gej acc;
        secp256k1_fe globalz, globalz_inv;

        secp256k1_ge_set_all_gej(out_ct, &groupj[1], EXHAUSTIVE_SUBGROUP_ORDER - 1);
        for (i = 1; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
            CHECK_EX(secp256k1_ge_eq_var(&out_ct[i - 1], &group[i]), "ex set_all_gej", i);
        }
        secp256k1_ge_set_all_gej_var(out_var, groupj, EXHAUSTIVE_SUBGROUP_ORDER);
        for (i = 0; i < EXHAUSTIVE_SUBGROUP_ORDER; i++) {
            CHECK_EX(secp256k1_ge_eq_var(&out_var[i], &group[i]), "ex set_all_gej_var", i);
        }

        /* Build progressive z-ratio table acc_k = k*G_19 and convert via globalz. */
        acc = groupj[1];
        secp256k1_ge_set_xy(&tbl[0], &acc.x, &acc.y);
        secp256k1_fe_set_int(&zr[0], 1);
        for (i = 1; i < EXHAUSTIVE_SUBGROUP_ORDER - 1; i++) {
            secp256k1_gej_add_ge_var(&acc, &acc, &g_ex, &zr[i]);
            secp256k1_ge_set_xy(&tbl[i], &acc.x, &acc.y);
        }
        globalz = acc.z;
        secp256k1_ge_table_set_globalz(EXHAUSTIVE_SUBGROUP_ORDER - 1, tbl, zr);
        secp256k1_fe_inv(&globalz_inv, &globalz);
        for (i = 0; i < EXHAUSTIVE_SUBGROUP_ORDER - 1; i++) {
            secp256k1_ge unscaled;
            secp256k1_ge_set_ge_zinv(&unscaled, &tbl[i], &globalz_inv);
            CHECK_EX(secp256k1_ge_eq_var(&unscaled, &group[i + 1]), "ex table_set_globalz", i);
        }
    }
}

/* Part 2: Exhaustive algebraic boundary checks on the real bk383/bk511 curve. */
enum { EX_BASIS_N = 17 };

typedef struct {
    const secp256k1_scalar *sc;
    const secp256k1_ge *pt;
} ex_multi_data;

static int ex_multi_cb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *cbdata) {
    ex_multi_data *d = (ex_multi_data *)cbdata;
    *sc = d->sc[idx];
    *pt = d->pt[idx];
    return 1;
}

static void build_basis(const BK_CONTEXT *ctx, secp256k1_scalar *basis_s, secp256k1_ge *basis_p, secp256k1_gej *basis_pj) {
    static const uint64_t lam_w[BK_SC_WORDS] = BK_SC_LAMBDA;
    secp256k1_scalar lam, two_lam, one, half;
    int i;

    for (i = 0; i < BK_SC_WORDS; i++) lam.d[i] = lam_w[i];
    secp256k1_scalar_add(&two_lam, &lam, &lam);
    secp256k1_scalar_set_int(&one, 1);
    /* (n - 1) / 2 = -1/2 mod n; compute by halving -1 = n - 1. */
    secp256k1_scalar_negate(&half, &one);
    {
        unsigned char hb[BK_L];
        unsigned int carry = 0;
        size_t b;
        secp256k1_scalar_get_bytes(hb, &half);
        for (b = 0; b < BK_L; b++) {
            unsigned int next_carry = hb[b] & 1U;
            hb[b] = (unsigned char)((hb[b] >> 1) | (carry << 7));
            carry = next_carry;
        }
        secp256k1_scalar_set_bytes(&half, hb, NULL);
    }

    /* 0, 1..5, -1..-5, lambda, -lambda, 2*lambda, -2*lambda, (n-1)/2, (n+1)/2 */
    secp256k1_scalar_set_int(&basis_s[0], 0);
    for (i = 1; i <= 5; i++) {
        secp256k1_scalar_set_int(&basis_s[i], (unsigned int)i);
        secp256k1_scalar_negate(&basis_s[5 + i], &basis_s[i]);
    }
    basis_s[11] = lam;
    secp256k1_scalar_negate(&basis_s[12], &lam);
    basis_s[13] = two_lam;
    secp256k1_scalar_negate(&basis_s[14], &two_lam);
    basis_s[15] = half;
    secp256k1_scalar_add(&basis_s[16], &half, &one);

    for (i = 0; i < EX_BASIS_N; i++) {
        secp256k1_fe z;
        secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &basis_p[i], &basis_s[i]);
        secp256k1_gej_set_ge(&basis_pj[i], &basis_p[i]);
        if (i > 0) {
            make_deterministic_fe(&z, (unsigned int)(i * 11 + 3));
            secp256k1_gej_rescale(&basis_pj[i], &z);
        }
    }
    CHECK_EX(secp256k1_ge_is_infinity(&basis_p[0]), "basis[0] == O", 0);
    {
        secp256k1_ge lg;
        secp256k1_ge_mul_lambda(&lg, &secp256k1_ge_const_g);
        CHECK_EX(secp256k1_ge_eq_var(&basis_p[11], &lg), "basis[11] == lambda*G", 0);
    }
}

static void test_exhaustive_real_ecmult(const BK_CONTEXT *ctx, const secp256k1_scalar *basis_s, const secp256k1_ge *basis_p, const secp256k1_gej *basis_pj) {
    secp256k1_scratch *scratch;
    int i, j, k;

    /* 1. Exhaustive ecmult_const and ecmult_const_xonly over all 17 x 17 pairs. */
    for (i = 0; i < EX_BASIS_N; i++) {
        for (j = 0; j < EX_BASIS_N; j++) {
            secp256k1_scalar prod;
            secp256k1_ge expected;
            secp256k1_gej resj;

            secp256k1_scalar_mul(&prod, &basis_s[i], &basis_s[j]);
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &expected, &prod);

            secp256k1_ecmult_const(&resj, &basis_p[i], &basis_s[j]);
            CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult_const", i * 100 + j);

            if (i > 0 && j > 0) {
                secp256k1_fe x_out, xd, xn;
                CHECK_EX(secp256k1_ecmult_const_xonly(&x_out, &basis_p[i].x, NULL, &basis_s[j], 1) == 1, "ex xonly null d", i * 100 + j);
                CHECK_EX(secp256k1_fe_equal(&x_out, &expected.x) == 1, "ex xonly null d eq", i * 100 + j);

                make_deterministic_fe(&xd, (unsigned int)(i * 19 + j + 1));
                secp256k1_fe_mul(&xn, &xd, &basis_p[i].x);
                CHECK_EX(secp256k1_ecmult_const_xonly(&x_out, &xn, &xd, &basis_s[j], 0) == 1, "ex xonly frac d", i * 100 + j);
                CHECK_EX(secp256k1_fe_equal(&x_out, &expected.x) == 1, "ex xonly frac d eq", i * 100 + j);
            }
        }
    }

    /* 2. Exhaustive ecmult(a*P + b*G) over 7 core boundary scalars x 7 x 7 = 343 triples. */
    {
        static const int idx7[7] = { 0, 1, 2, 6, 7, 11, 12 }; /* 0, 1, 2, -1, -2, lam, -lam */
        for (i = 0; i < 7; i++) {
            for (j = 0; j < 7; j++) {
                for (k = 0; k < 7; k++) {
                    secp256k1_scalar total;
                    secp256k1_ge expected;
                    secp256k1_gej resj;

                    secp256k1_scalar_mul(&total, &basis_s[idx7[i]], &basis_s[idx7[j]]);
                    secp256k1_scalar_add(&total, &total, &basis_s[idx7[k]]);
                    secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &expected, &total);

                    secp256k1_ecmult(&resj, &basis_pj[idx7[i]], &basis_s[idx7[j]], &basis_s[idx7[k]]);
                    CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult triple", i * 100 + j * 10 + k);
                }
            }
        }

        /* 3. Exhaustive ecmult_multi_var:
         *    - 7^3 = 343 scalar triples with independent G scalar (distinct points)
         *    - equal-points cases (pt[1] == pt[0])
         *    - scratch == NULL fallback (ecmult_multi_simple_var)
         *    - Pippenger batch (n = 96 >= ECMULT_PIPPENGER_THRESHOLD = 88).
         *    256 KiB scratch covers both Strauss and 96-point Pippenger on bk511. */
        scratch = secp256k1_scratch_create(&ctx->error_callback, 262144);
        CHECK_EX(scratch != NULL, "ex scratch", 0);
        for (i = 0; i < 7; i++) {
            for (j = 0; j < 7; j++) {
                for (k = 0; k < 7; k++) {
                    secp256k1_scalar msc[2];
                    secp256k1_ge mpt[2];
                    ex_multi_data d;
                    secp256k1_scalar total, t0, t1, g_sc;
                    secp256k1_ge expected;
                    secp256k1_gej resj;

                    msc[0] = basis_s[idx7[i]];
                    msc[1] = basis_s[idx7[j]];
                    mpt[0] = basis_p[idx7[k]];
                    mpt[1] = basis_p[idx7[(k + 2) % 7]];
                    g_sc = basis_s[idx7[(i + j + k) % 7]];
                    d.sc = msc;
                    d.pt = mpt;

                    secp256k1_scalar_mul(&t0, &msc[0], &basis_s[idx7[k]]);
                    secp256k1_scalar_mul(&t1, &msc[1], &basis_s[idx7[(k + 2) % 7]]);
                    secp256k1_scalar_add(&total, &t0, &t1);
                    secp256k1_scalar_add(&total, &total, &g_sc);
                    secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &expected, &total);

                    CHECK_EX(secp256k1_ecmult_multi_var(&ctx->error_callback, scratch, &resj, &g_sc, ex_multi_cb, &d, 2) == 1,
                             "ex ecmult_multi", i * 100 + j * 10 + k);
                    CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult_multi eq", i * 100 + j * 10 + k);
                }
            }
        }
        /* Equal points (pt[1] == pt[0]) + scratch == NULL fallback. */
        for (k = 0; k < 7; k++) {
            for (i = 0; i < 7; i++) {
                secp256k1_scalar msc[2];
                secp256k1_ge mpt[2];
                ex_multi_data d;
                secp256k1_scalar total, t0, t1, g_sc;
                secp256k1_ge expected;
                secp256k1_gej resj;

                msc[0] = basis_s[idx7[i]];
                msc[1] = basis_s[idx7[(i + 3) % 7]];
                mpt[0] = basis_p[idx7[k]];
                mpt[1] = basis_p[idx7[k]];
                g_sc = basis_s[idx7[(k + 1) % 7]];
                d.sc = msc;
                d.pt = mpt;

                secp256k1_scalar_mul(&t0, &msc[0], &basis_s[idx7[k]]);
                secp256k1_scalar_mul(&t1, &msc[1], &basis_s[idx7[k]]);
                secp256k1_scalar_add(&total, &t0, &t1);
                secp256k1_scalar_add(&total, &total, &g_sc);
                secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &expected, &total);

                CHECK_EX(secp256k1_ecmult_multi_var(&ctx->error_callback, scratch, &resj, &g_sc, ex_multi_cb, &d, 2) == 1,
                         "ex ecmult_multi equal_pts", k * 10 + i);
                CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult_multi equal_pts eq", k * 10 + i);

                CHECK_EX(secp256k1_ecmult_multi_var(&ctx->error_callback, NULL, &resj, &g_sc, ex_multi_cb, &d, 2) == 1,
                         "ex ecmult_multi null_scratch", k * 10 + i);
                CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult_multi null_scratch eq", k * 10 + i);
            }
        }
        /* Pippenger batch (n = 96 >= ECMULT_PIPPENGER_THRESHOLD = 88). */
        {
            enum { EX_PIP_N = 96 };
            secp256k1_scalar pip_sc[EX_PIP_N];
            secp256k1_ge pip_pt[EX_PIP_N];
            ex_multi_data d;
            secp256k1_scalar total, term, g_sc;
            secp256k1_ge expected;
            secp256k1_gej resj;

            g_sc = basis_s[15];
            total = g_sc;
            for (i = 0; i < EX_PIP_N; i++) {
                int si = i % EX_BASIS_N;
                int pi = (i * 5 + 3) % EX_BASIS_N;
                pip_sc[i] = basis_s[si];
                pip_pt[i] = basis_p[pi];
                secp256k1_scalar_mul(&term, &pip_sc[i], &basis_s[pi]);
                secp256k1_scalar_add(&total, &total, &term);
            }
            d.sc = pip_sc;
            d.pt = pip_pt;
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &expected, &total);
            CHECK_EX(secp256k1_ecmult_multi_var(&ctx->error_callback, scratch, &resj, &g_sc, ex_multi_cb, &d, EX_PIP_N) == 1,
                     "ex ecmult_multi pippenger", EX_PIP_N);
            CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &expected), "ex ecmult_multi pippenger eq", EX_PIP_N);
        }
        secp256k1_scratch_destroy(&ctx->error_callback, scratch);
    }

    /* 4. Bit-boundary scalars 2^b and 2^b - 1 (b = 0..BK_SC_BITS) across
     *    ecmult_gen, ecmult_const, ecmult_const_xonly, and ecmult. */
    {
        secp256k1_gej acc_pow, g_j, neg_g;
        secp256k1_scalar sc_pow, sc_pm1, one;
        int b;

        secp256k1_scalar_set_int(&one, 1);
        secp256k1_scalar_set_int(&sc_pow, 1);
        secp256k1_gej_set_ge(&g_j, &secp256k1_ge_const_g);
        secp256k1_gej_neg(&neg_g, &g_j);
        acc_pow = g_j;

        for (b = 0; b <= BK_SC_BITS; b++) {
            secp256k1_ge gen_pow, gen_pm1;
            secp256k1_gej exp_pm1, resj, exp_sum;
            secp256k1_fe x_out;

            /* ecmult_gen(2^b) and ecmult_gen(2^b - 1) */
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &gen_pow, &sc_pow);
            CHECK_EX(secp256k1_gej_eq_ge_var(&acc_pow, &gen_pow), "ex gen 2^b", b);

            secp256k1_scalar_negate(&sc_pm1, &one);
            secp256k1_scalar_add(&sc_pm1, &sc_pow, &sc_pm1);
            secp256k1_gej_add_var(&exp_pm1, &acc_pow, &neg_g, NULL);
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &gen_pm1, &sc_pm1);
            CHECK_EX(secp256k1_gej_eq_ge_var(&exp_pm1, &gen_pm1), "ex gen 2^b-1", b);

            /* ecmult_const(G, 2^b) and ecmult_const(G, 2^b - 1) */
            secp256k1_ecmult_const(&resj, &secp256k1_ge_const_g, &sc_pow);
            CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &gen_pow), "ex const 2^b", b);
            secp256k1_ecmult_const(&resj, &secp256k1_ge_const_g, &sc_pm1);
            CHECK_EX(secp256k1_gej_eq_ge_var(&resj, &gen_pm1), "ex const 2^b-1", b);

            /* ecmult_const_xonly(G.x, 2^b) and (when nonzero) (G.x, 2^b - 1) */
            if (!secp256k1_scalar_is_zero(&sc_pow)) {
                CHECK_EX(secp256k1_ecmult_const_xonly(&x_out, &secp256k1_ge_const_g.x, NULL, &sc_pow, 1) == 1, "ex xonly 2^b", b);
                CHECK_EX(secp256k1_fe_equal(&x_out, &gen_pow.x) == 1, "ex xonly 2^b eq", b);
            }
            if (!secp256k1_scalar_is_zero(&sc_pm1)) {
                CHECK_EX(secp256k1_ecmult_const_xonly(&x_out, &secp256k1_ge_const_g.x, NULL, &sc_pm1, 1) == 1, "ex xonly 2^b-1", b);
                CHECK_EX(secp256k1_fe_equal(&x_out, &gen_pm1.x) == 1, "ex xonly 2^b-1 eq", b);
            }

            /* ecmult((2^b - 1)*G + 2^b*G) == (2^(b+1) - 1)*G */
            secp256k1_gej_add_var(&exp_sum, &exp_pm1, &acc_pow, NULL);
            secp256k1_ecmult(&resj, &g_j, &sc_pm1, &sc_pow);
            CHECK_EX(secp256k1_gej_eq_var(&resj, &exp_sum), "ex ecmult 2^b", b);

            secp256k1_scalar_add(&sc_pow, &sc_pow, &sc_pow);
            secp256k1_gej_double_var(&acc_pow, &acc_pow, NULL);
        }
    }
}

static int ex_ecdsa_nonce_fixed(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                                const unsigned char *algo16, void *data, unsigned int attempt) {
    (void)msg; (void)key; (void)algo16;
    if (attempt > 0) {
        return 0;
    }
    memcpy(nonce, data, BK_L);
    return 1;
}

#ifdef ENABLE_MODULE_SCHNORRSIG
static int ex_schnorr_nonce_fixed(unsigned char *nonce, const unsigned char *msg, size_t msglen,
                                  const unsigned char *key, const unsigned char *pk,
                                  const unsigned char *algo, size_t algolen, void *data) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen;
    memcpy(nonce, data, BK_L);
    return 1;
}
#endif

static void test_exhaustive_modules(const BK_CONTEXT *ctx, const secp256k1_scalar *basis_s, const secp256k1_ge *basis_p) {
    unsigned char msg32[32], aux32[32], msg_hash[BK_L];
    int i, j;
#ifdef ENABLE_MODULE_ELLSWIFT
    int ell_inv_hits = 0;
#endif

    for (i = 0; i < 32; i++) {
        msg32[i] = (unsigned char)(i * 17 + 3);
        aux32[i] = (unsigned char)(i * 29 + 7);
    }
    for (i = 0; i < BK_L; i++) {
        msg_hash[i] = (unsigned char)(i * 23 + 5);
    }
    (void)msg32;
    (void)aux32;

    for (i = 1; i < EX_BASIS_N; i++) {
        unsigned char sk[BK_L], comp[BK_L], uncomp[2 * BK_L + 1];
        size_t comp_len = sizeof(comp), uncomp_len = sizeof(uncomp);
        BK_PUBKEY pk, pk_p1, pk_p2, pk_neg;
        BK_ECDSA_SIGNATURE sig;
        secp256k1_ge pk_loaded;

        secp256k1_scalar_get_bytes(sk, &basis_s[i]);
        CHECK_EX(BK_FN(ec_seckey_verify)(ctx, sk) == 1, "ex mod sk verify", i);
        CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "ex mod pk create", i);
        CHECK_EX(secp256k1_pubkey_load(ctx, &pk_loaded, &pk) == 1 && secp256k1_ge_eq_var(&pk_loaded, &basis_p[i]), "ex mod pk load eq", i);
        CHECK_EX(BK_FN(ec_pubkey_serialize)(ctx, comp, &comp_len, &pk, BK_EC_COMPRESSED) == 1 && comp_len == BK_L, "ex mod ser comp", i);
        CHECK_EX(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &uncomp_len, &pk, BK_EC_UNCOMPRESSED) == 1 && uncomp_len == 2 * BK_L + 1, "ex mod ser uncomp", i);
        CHECK_EX(BK_FN(ec_pubkey_parse)(ctx, &pk_p1, comp, comp_len) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_p1) == 0, "ex mod parse comp", i);
        CHECK_EX(BK_FN(ec_pubkey_parse)(ctx, &pk_p2, uncomp, uncomp_len) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_p2) == 0, "ex mod parse uncomp", i);

        /* P + (-P) == O rejected by ec_pubkey_combine. */
        pk_neg = pk;
        CHECK_EX(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "ex mod negate", i);
        {
            const BK_PUBKEY *pair[2];
            BK_PUBKEY sum;
            pair[0] = &pk; pair[1] = &pk_neg;
            CHECK_EX(BK_FN(ec_pubkey_combine)(ctx, &sum, pair, 2) == 0, "ex mod P+(-P)=O", i);
        }

        /* ECDSA sign + verify. */
        CHECK_EX(BK_FN(ecdsa_sign)(ctx, &sig, msg_hash, sk, NULL, NULL) == 1, "ex mod ecdsa sign", i);
        CHECK_EX(BK_FN(ecdsa_verify)(ctx, &sig, msg_hash, &pk) == 1, "ex mod ecdsa verify", i);

#ifdef ENABLE_MODULE_RECOVERY
        {
            BK_ECDSA_RECOVERABLE_SIGNATURE rsig;
            BK_PUBKEY rec_pk;
            CHECK_EX(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg_hash, sk, NULL, NULL) == 1, "ex mod rec sign", i);
            CHECK_EX(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig, msg_hash) == 1, "ex mod rec recover", i);
            CHECK_EX(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "ex mod rec pk eq", i);
        }
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
        {
            BK_KEYPAIR kp;
            BK_PUBKEY kp_pk;
            CHECK_EX(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "ex mod kp create", i);
            CHECK_EX(BK_FN(keypair_pub)(ctx, &kp_pk, &kp) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &kp_pk, &pk) == 0, "ex mod kp pub", i);
#ifdef ENABLE_MODULE_SCHNORRSIG
            {
                unsigned char ssig[2 * BK_L];
                CHECK_EX(BK_FN(schnorrsig_sign32)(ctx, ssig, msg32, &kp, aux32) == 1, "ex mod schnorr sign", i);
                CHECK_EX(BK_FN(schnorrsig_verify)(ctx, ssig, msg32, 32, &pk) == 1, "ex mod schnorr verify", i);
            }
#endif
        }
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
        {
            unsigned char ell[2 * BK_L];
            BK_PUBKEY ell_pk;
            int c;
            CHECK_EX(BK_FN(ellswift_create)(ctx, ell, sk, aux32) == 1, "ex mod ell create", i);
            CHECK_EX(BK_FN(ellswift_decode)(ctx, &ell_pk, ell) == 1, "ex mod ell decode", i);
            CHECK_EX(BK_FN(ec_pubkey_cmp)(ctx, &ell_pk, &pk) == 0, "ex mod ell roundtrip", i);
            for (c = 0; c < 8; c++) {
                secp256k1_fe u, t, x_dec;
                secp256k1_fe_set_int_unchecked(&u, (i * 13) + c + 5);
                if (bk_ellswift_xswiftec_inv_var(&t, &basis_p[i].x, &u, c)) {
                    bk_ellswift_xswiftec_var(&x_dec, &u, &t);
                    CHECK_EX(secp256k1_fe_equal(&x_dec, &basis_p[i].x) == 1, "ex mod ell inv", i * 10 + c);
                    ell_inv_hits++;
                }
            }
        }
#endif
    }
#ifdef ENABLE_MODULE_ELLSWIFT
    CHECK_EX(ell_inv_hits > 0, "ex mod ell inv hits > 0", ell_inv_hits);
#endif

    /* Pairwise ECDH + ElligatorSwift XDH + MuSig2 + Silent Payments across boundary keys. */
    {
        static const int pair_idx[4] = { 1, 6, 11, 15 }; /* 1, -1, lambda, (n-1)/2 */
        for (i = 0; i < 4; i++) {
            for (j = i + 1; j < 4; j++) {
                unsigned char ski[BK_L], skj[BK_L];
                BK_PUBKEY pki, pkj;
                secp256k1_scalar_get_bytes(ski, &basis_s[pair_idx[i]]);
                secp256k1_scalar_get_bytes(skj, &basis_s[pair_idx[j]]);
                CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pki, ski) == 1, "ex pair pki", i * 10 + j);
                CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pkj, skj) == 1, "ex pair pkj", i * 10 + j);

#ifdef ENABLE_MODULE_ECDH
                {
                    unsigned char s1[32], s2[32];
                    CHECK_EX(BK_FN(ecdh)(ctx, s1, &pkj, ski, NULL, NULL) == 1, "ex pair ecdh1", i * 10 + j);
                    CHECK_EX(BK_FN(ecdh)(ctx, s2, &pki, skj, NULL, NULL) == 1, "ex pair ecdh2", i * 10 + j);
                    CHECK_EX(memcmp(s1, s2, 32) == 0, "ex pair ecdh eq", i * 10 + j);
                }
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
                {
                    unsigned char elli[2 * BK_L], ellj[2 * BK_L], s1[32], s2[32];
                    CHECK_EX(BK_FN(ellswift_create)(ctx, elli, ski, NULL) == 1, "ex pair elli", i * 10 + j);
                    CHECK_EX(BK_FN(ellswift_create)(ctx, ellj, skj, aux32) == 1, "ex pair ellj", i * 10 + j);
                    CHECK_EX(BK_FN(ellswift_xdh)(ctx, s1, elli, ellj, ski, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "ex pair xdh1", i * 10 + j);
                    CHECK_EX(BK_FN(ellswift_xdh)(ctx, s2, elli, ellj, skj, 1, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "ex pair xdh2", i * 10 + j);
                    CHECK_EX(memcmp(s1, s2, 32) == 0, "ex pair xdh eq", i * 10 + j);
                }
#endif

#if defined(ENABLE_MODULE_MUSIG) && defined(ENABLE_MODULE_SCHNORRSIG) && defined(ENABLE_MODULE_EXTRAKEYS)
                {
                    BK_KEYPAIR kpi, kpj;
                    BK_PUBKEY agg_pk;
                    const BK_PUBKEY *pks[2];
                    BK_MUSIG_KEYAGG_CACHE cache;
                    BK_MUSIG_SECNONCE sni, snj;
                    BK_MUSIG_PUBNONCE pni, pnj;
                    const BK_MUSIG_PUBNONCE *pns[2];
                    BK_MUSIG_AGGNONCE an;
                    BK_MUSIG_SESSION sess;
                    BK_MUSIG_PARTIAL_SIG psi, psj;
                    const BK_MUSIG_PARTIAL_SIG *pss[2];
                    unsigned char sig[2 * BK_L];

                    CHECK_EX(BK_FN(keypair_create)(ctx, &kpi, ski) == 1, "ex musig kpi", i * 10 + j);
                    CHECK_EX(BK_FN(keypair_create)(ctx, &kpj, skj) == 1, "ex musig kpj", i * 10 + j);
                    pks[0] = &pki; pks[1] = &pkj;
                    CHECK_EX(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pks, 2) == 1, "ex musig agg", i * 10 + j);
                    CHECK_EX(BK_FN(musig_nonce_gen_counter)(ctx, &sni, &pni, (uint64_t)(i * 10 + j + 1), &kpi, msg32, &cache, NULL) == 1, "ex musig ngi", i * 10 + j);
                    CHECK_EX(BK_FN(musig_nonce_gen_counter)(ctx, &snj, &pnj, (uint64_t)(i * 10 + j + 100), &kpj, msg32, &cache, NULL) == 1, "ex musig ngj", i * 10 + j);
                    pns[0] = &pni; pns[1] = &pnj;
                    CHECK_EX(BK_FN(musig_nonce_agg)(ctx, &an, pns, 2) == 1, "ex musig nagg", i * 10 + j);
                    CHECK_EX(BK_FN(musig_nonce_process)(ctx, &sess, &an, msg32, &cache) == 1, "ex musig proc", i * 10 + j);
                    CHECK_EX(BK_FN(musig_partial_sign)(ctx, &psi, &sni, &kpi, &cache, &sess) == 1, "ex musig psi", i * 10 + j);
                    CHECK_EX(BK_FN(musig_partial_sign)(ctx, &psj, &snj, &kpj, &cache, &sess) == 1, "ex musig psj", i * 10 + j);
                    pss[0] = &psi; pss[1] = &psj;
                    CHECK_EX(BK_FN(musig_partial_sig_agg)(ctx, sig, &sess, pss, 2) == 1, "ex musig sagg", i * 10 + j);
                    CHECK_EX(BK_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &agg_pk) == 1, "ex musig verify", i * 10 + j);
                }
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
                {
                    unsigned char outpoint36[36];
                    const unsigned char *sk_in[1];
                    const BK_PUBKEY *pk_in[1];
                    BK_SP_RECIPIENT rec;
                    const BK_SP_RECIPIENT *rec_p[1];
                    BK_PUBKEY out_pk, spend_pk;
                    BK_PUBKEY *out_p[1];
                    const BK_PUBKEY *tx_p[1];
                    BK_SP_PREVOUTS_SUMMARY sum;
                    BK_SP_FOUND_OUTPUT fo;
                    BK_SP_FOUND_OUTPUT *fo_p[1];
                    uint32_t nf = 0;
                    unsigned char full_sk[BK_L];
                    int m;

                    for (m = 0; m < 36; m++) outpoint36[m] = (unsigned char)(m + i * 7 + j);
                    sk_in[0] = ski; pk_in[0] = &pki;
                    rec.scan_pubkey = pkj; rec.spend_pubkey = pki; rec.index = 0;
                    rec_p[0] = &rec; out_p[0] = &out_pk; tx_p[0] = &out_pk; fo_p[0] = &fo;
                    CHECK_EX(BK_FN(silentpayments_sender_create_outputs)(ctx, out_p, rec_p, 1, outpoint36, NULL, 0, sk_in, 1) == 1, "ex sp send", i * 10 + j);
                    CHECK_EX(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint36, pk_in, 1) == 1, "ex sp sum", i * 10 + j);
                    CHECK_EX(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fo_p, &nf, tx_p, 1, skj, &sum, &pki, NULL, NULL) == 1 && nf == 1, "ex sp scan", i * 10 + j);
                    memcpy(full_sk, ski, BK_L);
                    CHECK_EX(BK_FN(ec_seckey_tweak_add)(ctx, full_sk, fo.tweak) == 1, "ex sp tw", i * 10 + j);
                    CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &spend_pk, full_sk) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &spend_pk, &fo.output) == 0, "ex sp eq", i * 10 + j);
                }
#endif
            }
        }
    }

    /* Pairwise (d, k) boundary sweep for ECDSA, Recovery, Extrakeys tweak cancellation,
     * Schnorr custom full-width nonces, and ElligatorSwift u = {0, 1, p-1} edge cases. */
    {
        /* 8 boundary scalars: 1, 2, -1, -2, lambda, -lambda, (n-1)/2, (n+1)/2 */
        static const int dk_idx[8] = { 1, 2, 6, 7, 11, 12, 15, 16 };
        unsigned char m_buf[BK_L];
        for (i = 0; i < BK_L; i++) {
            m_buf[i] = (unsigned char)(i * 19 + 7);
        }
        for (i = 0; i < 8; i++) {
            unsigned char d_bytes[BK_L], neg_d_bytes[BK_L];
            secp256k1_scalar neg_d;
            BK_PUBKEY pk_d;
            secp256k1_scalar_get_bytes(d_bytes, &basis_s[dk_idx[i]]);
            secp256k1_scalar_negate(&neg_d, &basis_s[dk_idx[i]]);
            secp256k1_scalar_get_bytes(neg_d_bytes, &neg_d);
            CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk_d, d_bytes) == 1, "ex dk pk", i);

#ifdef ENABLE_MODULE_EXTRAKEYS
            {
                /* Canceling tweak d + (-d) == 0 mod n must fail and zero keypair. */
                BK_KEYPAIR kp_c, kp_zero;
                memset(&kp_zero, 0, sizeof(kp_zero));
                CHECK_EX(BK_FN(keypair_create)(ctx, &kp_c, d_bytes) == 1, "ex dk kp", i);
                CHECK_EX(BK_FN(keypair_tweak_add)(ctx, &kp_c, neg_d_bytes) == 0, "ex dk kp cancel", i);
                CHECK_EX(memcmp(&kp_c, &kp_zero, sizeof(kp_zero)) == 0, "ex dk kp cancel clears", i);
            }
#endif

            for (j = 0; j < 8; j++) {
                unsigned char k_bytes[BK_L];
                BK_ECDSA_SIGNATURE sig_e;
                secp256k1_scalar_get_bytes(k_bytes, &basis_s[dk_idx[j]]);

                /* ECDSA with fixed boundary nonce k (all 64 (d, k) pairs). */
                CHECK_EX(BK_FN(ecdsa_sign)(ctx, &sig_e, m_buf, d_bytes, ex_ecdsa_nonce_fixed, k_bytes) == 1, "ex dk ecdsa sign", i * 10 + j);
                CHECK_EX(BK_FN(ecdsa_verify)(ctx, &sig_e, m_buf, &pk_d) == 1, "ex dk ecdsa verify", i * 10 + j);
                CHECK_EX(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig_e) == 0, "ex dk ecdsa low-S", i * 10 + j);

#ifdef ENABLE_MODULE_RECOVERY
                {
                    BK_ECDSA_RECOVERABLE_SIGNATURE rsig_e;
                    BK_ECDSA_SIGNATURE conv_e;
                    BK_PUBKEY rec_pk;
                    unsigned char c1[2 * BK_L], c2[2 * BK_L];
                    CHECK_EX(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig_e, m_buf, d_bytes, ex_ecdsa_nonce_fixed, k_bytes) == 1, "ex dk rec sign", i * 10 + j);
                    CHECK_EX(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig_e, m_buf) == 1, "ex dk rec recover", i * 10 + j);
                    CHECK_EX(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk_d) == 0, "ex dk rec pk eq", i * 10 + j);
                    CHECK_EX(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &conv_e, &rsig_e) == 1, "ex dk rec conv", i * 10 + j);
                    CHECK_EX(BK_FN(ecdsa_signature_serialize_compact)(ctx, c1, &sig_e) == 1 &&
                             BK_FN(ecdsa_signature_serialize_compact)(ctx, c2, &conv_e) == 1 &&
                             memcmp(c1, c2, 2 * BK_L) == 0, "ex dk rec conv == sign", i * 10 + j);
                }
#endif

#if defined(ENABLE_MODULE_SCHNORRSIG) && defined(ENABLE_MODULE_EXTRAKEYS)
                /* Full-width boundary nonces (indices >= 2 have non-zero bytes in both 32-byte halves). */
                if (j >= 2) {
                    BK_KEYPAIR kp_d;
                    BK_SCHNORRSIG_EXTRAPARAMS ep = { BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT, ex_schnorr_nonce_fixed, NULL };
                    unsigned char ssig[2 * BK_L];
                    ep.ndata = k_bytes;
                    CHECK_EX(BK_FN(keypair_create)(ctx, &kp_d, d_bytes) == 1, "ex dk schnorr kp", i * 10 + j);
                    CHECK_EX(BK_FN(schnorrsig_sign_custom)(ctx, ssig, msg32, 32, &kp_d, &ep) == 1, "ex dk schnorr sign", i * 10 + j);
                    CHECK_EX(BK_FN(schnorrsig_verify)(ctx, ssig, msg32, 32, &pk_d) == 1, "ex dk schnorr verify", i * 10 + j);
                }
#endif
            }
        }

#ifdef ENABLE_MODULE_ELLSWIFT
        /* ElligatorSwift decode edge cases: u = 0, u = 1, u = p - 1 with t = 0, 1, p - 1. */
        {
            unsigned char ell_edge[2 * BK_L], p_minus_1_bytes[BK_L];
            secp256k1_fe pm1;
            int ui, ti;
            secp256k1_fe_set_int(&pm1, 1);
            secp256k1_fe_negate(&pm1, &pm1, 1);
            secp256k1_fe_normalize_var(&pm1);
            secp256k1_fe_get_bytes(p_minus_1_bytes, &pm1);
            for (ui = 0; ui < 3; ui++) {
                for (ti = 0; ti < 3; ti++) {
                    BK_PUBKEY dec_pk;
                    memset(ell_edge, 0, sizeof(ell_edge));
                    if (ui == 1) ell_edge[BK_L - 1] = 1;
                    else if (ui == 2) memcpy(ell_edge, p_minus_1_bytes, BK_L);
                    if (ti == 1) ell_edge[2 * BK_L - 1] = 1;
                    else if (ti == 2) memcpy(ell_edge + BK_L, p_minus_1_bytes, BK_L);
                    CHECK_EX(BK_FN(ellswift_decode)(ctx, &dec_pk, ell_edge) == 1, "ex ell edge decode", ui * 10 + ti);
                }
            }
        }
#endif
    }
}

int main(void) {
    BK_CONTEXT *ctx;
    secp256k1_scalar basis_s[EX_BASIS_N];
    secp256k1_ge basis_p[EX_BASIS_N];
    secp256k1_gej basis_pj[EX_BASIS_N];
    unsigned char seed32[32];
    int i;

    setbuf(stdout, NULL);
    setbuf(stderr, NULL);

    /* Part 1: exhaustive order-19 subgroup tests (z=1 and rescaled z). */
    test_exhaustive_subgroup(0);
    test_exhaustive_subgroup(1);

    /* Part 2: real-curve boundary exhaustive tests with randomized context. */
    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_EX(ctx != NULL, "ex ctx", 0);
    for (i = 0; i < 32; i++) seed32[i] = (unsigned char)(i * 37 + 11);
    CHECK_EX(BK_FN(context_randomize)(ctx, seed32) == 1, "ex randomize", 0);

    build_basis(ctx, basis_s, basis_p, basis_pj);
    test_exhaustive_real_ecmult(ctx, basis_s, basis_p, basis_pj);
    test_exhaustive_modules(ctx, basis_s, basis_p);

    BK_FN(context_destroy)(ctx);

    if (failures) {
        printf("%s: %d exhaustive tests FAILED\n", BK_NAME, failures);
        return EXIT_FAILURE;
    }
    printf("%s: all exhaustive tests passed\n", BK_NAME);
    return EXIT_SUCCESS;
}

#endif /* !defined(EXHAUSTIVE_TEST_ORDER) */
