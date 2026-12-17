/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Group, hash and Schnorr verification tests for one curve
 * (-DBK_CURVE=383|511). Data from bk/tools/gen_sigdata.py. */

#include <stdio.h>
#include <stdlib.h>

#include "bk_impl.h"
#include "bk_testrand.h"

#if BK_CURVE == 383
#include "testdata/bk383_sigs.h"
#include "testdata/bk383_modules.h"
#else
#include "testdata/bk511_sigs.h"
#include "testdata/bk511_modules.h"
#endif

static int test_count = 32;

static void test_rand_scalar(secp256k1_scalar *r) {
    unsigned char buf[BK_L];
    bk_testrand_bytes_test(buf, BK_L);
    secp256k1_scalar_set_bytes(r, buf, NULL);
}

static void test_rand_scalar_nonzero(secp256k1_scalar *r) {
    do {
        test_rand_scalar(r);
    } while (secp256k1_scalar_is_zero(r));
}

static void test_rand_seckey(unsigned char out[BK_L]) {
    secp256k1_scalar s;
    test_rand_scalar_nonzero(&s);
    secp256k1_scalar_get_bytes(out, &s);
}

static int failures = 0;
#define CHECK_T(cond, what, i) do { if (!(cond)) { \
    fprintf(stderr, "FAIL: %s (case %d) at %s:%d\n", what, (int)(i), __FILE__, __LINE__); failures++; } } while (0)

#ifdef ENABLE_MODULE_SCHNORRSIG
static int verify_case(const unsigned char *pk, const unsigned char *sig, size_t siglen,
                       const unsigned char *msg, size_t msglen) {
    BK_PUBKEY p;
    if (siglen != 2 * BK_L) {
        return 0;
    }
    if (!BK_FN(ec_pubkey_parse)(BK_FN(context_static), &p, pk, BK_L)) {
        return 0;
    }
    return BK_FN(schnorrsig_verify)(BK_FN(context_static), sig, msg, msglen, &p);
}
#endif

static void test_hash_wide(void) {
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(BK_FN(context_static));
    int i;
    for (i = 0; i < TD_HASH_WIDE_COUNT; i++) {
        unsigned char out[BK_L];
        const unsigned char *piece = td_hash_wide[i].msglen ? (td_hash_wide_msgs + td_hash_wide[i].msgoff) : NULL;
        size_t len = td_hash_wide[i].msglen;
        bk_hash_wide(hash_ctx, out, td_hash_wide[i].tag, td_hash_wide[i].taglen,
                     &piece, &len, len ? 1 : 0);
        CHECK_T(memcmp(out, td_hash_wide[i].out, BK_L) == 0, "hash_wide reference vector", i);

        /* Multi-piece equivalence across SHA-256 block boundaries. */
        if (len >= 3) {
            unsigned char out_split[BK_L];
            const unsigned char *parts[3];
            size_t lens[3];
            parts[0] = piece;           lens[0] = 1;
            parts[1] = piece + 1;       lens[1] = len / 2;
            parts[2] = piece + 1 + len / 2; lens[2] = len - 1 - len / 2;
            bk_hash_wide(hash_ctx, out_split, td_hash_wide[i].tag, td_hash_wide[i].taglen,
                         parts, lens, 3);
            CHECK_T(memcmp(out_split, td_hash_wide[i].out, BK_L) == 0, "hash_wide multi-piece", i);
        }

#ifdef ENABLE_MODULE_SCHNORRSIG
        /* Verify precomputed challenge midstates match dynamic bk_hash_wide. */
        {
            static const unsigned char chal_tag[] = BK_NAME "/challenge";
            if (td_hash_wide[i].taglen == sizeof(chal_tag) - 1 &&
                memcmp(td_hash_wide[i].tag, chal_tag, sizeof(chal_tag) - 1) == 0) {
                unsigned char out_mid[BK_L];
                bk_hash_wide_midstate(hash_ctx, out_mid,
                                      bkschnorr_challenge_mid0, bkschnorr_challenge_mid1,
                                      &piece, &len, len ? 1 : 0);
                CHECK_T(memcmp(out_mid, td_hash_wide[i].out, BK_L) == 0, "challenge midstate matches hash_wide", i);
            }
        }
#endif
    }
}

static int gej_is_ge(secp256k1_gej *a, const secp256k1_ge *b) {
    secp256k1_ge t;
    if (secp256k1_gej_is_infinity(a)) return 0;
    secp256k1_ge_set_gej_var(&t, a);
    return secp256k1_ge_eq_var(&t, b);
}

static void test_group(void) {
    secp256k1_gej r, gj;
    secp256k1_ge lg;
    secp256k1_scalar k, zero;
    int i;

    CHECK_T(secp256k1_ge_is_valid_var(&secp256k1_ge_const_g), "G on curve", 0);
    secp256k1_scalar_set_int(&zero, 0);
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);

    /* lambda * G == (beta * Gx, Gy), via both the G tables and the A path. */
    secp256k1_ge_mul_lambda(&lg, &secp256k1_ge_const_g);
    {
        static const uint64_t lam[BK_SC_WORDS] = BK_SC_LAMBDA;
        for (i = 0; i < BK_SC_WORDS; i++) k.d[i] = lam[i];
    }
    secp256k1_ecmult(&r, &gj, &zero, &k);
    CHECK_T(gej_is_ge(&r, &lg), "lambda*G via G tables", 0);
    secp256k1_ecmult(&r, &gj, &k, NULL);
    CHECK_T(gej_is_ge(&r, &lg), "lambda*G via point path", 0);

    /* (n-1) * G == -G both ways; n-1 + 1 = n gives infinity. */
    secp256k1_scalar_set_int(&k, 1);
    secp256k1_scalar_negate(&k, &k);
    secp256k1_ge_neg(&lg, &secp256k1_ge_const_g);
    secp256k1_ecmult(&r, &gj, &zero, &k);
    CHECK_T(gej_is_ge(&r, &lg), "(n-1)*G via G tables", 0);
    secp256k1_ecmult(&r, &gj, &k, NULL);
    CHECK_T(gej_is_ge(&r, &lg), "(n-1)*G via point path", 0);
    {
        secp256k1_scalar one;
        secp256k1_scalar_set_int(&one, 1);
        secp256k1_ecmult(&r, &gj, &k, &one);
        CHECK_T(secp256k1_gej_is_infinity(&r), "(n-1)*G + G is infinity", 0);
    }

    /* Zero-length ge_set_all_gej no-op and bk_gej_add_{xy,zinv_xy}_var doubling/cancel/inf paths. */
    {
        secp256k1_ge out_dummy[1], g2_ge;
        secp256k1_gej in_dummy[1], acc, g2_gej;
        secp256k1_fe z, zinv, z2, z3, bx, by;

        secp256k1_gej_set_infinity(&in_dummy[0]);
        secp256k1_ge_set_all_gej(out_dummy, in_dummy, 0);
        secp256k1_gej_double_var(&g2_gej, &gj, NULL);
        secp256k1_ge_set_gej_var(&g2_ge, &g2_gej);

        /* bk_gej_add_xy_var: O + G = G, G + G = 2G (doubling branch), G + (-G) = O. */
        secp256k1_gej_set_infinity(&acc);
        bk_gej_add_xy_var(&acc, &secp256k1_ge_const_g.x, &secp256k1_ge_const_g.y, 0);
        CHECK_T(gej_is_ge(&acc, &secp256k1_ge_const_g), "add_xy O+G==G", 0);
        bk_gej_add_xy_var(&acc, &secp256k1_ge_const_g.x, &secp256k1_ge_const_g.y, 0);
        CHECK_T(gej_is_ge(&acc, &g2_ge), "add_xy G+G==2G", 0);
        acc = gj;
        bk_gej_add_xy_var(&acc, &secp256k1_ge_const_g.x, &secp256k1_ge_const_g.y, 1);
        CHECK_T(secp256k1_gej_is_infinity(&acc), "add_xy G-G==O", 0);

        /* bk_gej_add_zinv_xy_var: same 3 branches with non-trivial bzinv = 1/7. */
        secp256k1_fe_set_int(&z, 7);
        secp256k1_fe_inv_var(&zinv, &z);
        secp256k1_fe_sqr(&z2, &z);
        secp256k1_fe_mul(&z3, &z2, &z);
        secp256k1_fe_mul(&bx, &secp256k1_ge_const_g.x, &z2);
        secp256k1_fe_mul(&by, &secp256k1_ge_const_g.y, &z3);
        secp256k1_fe_normalize_var(&bx);
        secp256k1_fe_normalize_var(&by);
        secp256k1_gej_set_infinity(&acc);
        bk_gej_add_zinv_xy_var(&acc, &bx, &by, 0, &zinv);
        CHECK_T(gej_is_ge(&acc, &secp256k1_ge_const_g), "add_zinv_xy O+G==G", 0);
        bk_gej_add_zinv_xy_var(&acc, &bx, &by, 0, &zinv);
        CHECK_T(gej_is_ge(&acc, &g2_ge), "add_zinv_xy G+G==2G", 0);
        acc = gj;
        bk_gej_add_zinv_xy_var(&acc, &bx, &by, 1, &zinv);
        CHECK_T(secp256k1_gej_is_infinity(&acc), "add_zinv_xy G-G==O", 0);
    }

    /* Seeded randomized group-law property tests (with non-trivial Z rescales). */
    for (i = 0; i < test_count; i++) {
        secp256k1_scalar sa, sb, sc, ssum;
        secp256k1_gej pa, pb, pc, lhs, rhs, tmp, arr_j[3];
        secp256k1_ge ga, gb, arr_ct[3], arr_vt[3];
        secp256k1_fe z1, z2, zinv;
        unsigned char zb[BK_L];

        test_rand_scalar_nonzero(&sa);
        test_rand_scalar_nonzero(&sb);
        test_rand_scalar_nonzero(&sc);
        secp256k1_ecmult(&pa, &gj, &zero, &sa);
        secp256k1_ecmult(&pb, &gj, &zero, &sb);
        secp256k1_ecmult(&pc, &gj, &zero, &sc);
        secp256k1_ge_set_gej_var(&ga, &pa);
        secp256k1_ge_set_gej_var(&gb, &pb);

        /* Rescale pa, pb by random non-zero Z coordinates. */
        do { bk_testrand_bytes_test(zb, BK_L); secp256k1_fe_set_bytes_mod(&z1, zb); } while (secp256k1_fe_normalizes_to_zero_var(&z1));
        do { bk_testrand_bytes_test(zb, BK_L); secp256k1_fe_set_bytes_mod(&z2, zb); } while (secp256k1_fe_normalizes_to_zero_var(&z2));
        secp256k1_gej_rescale(&pa, &z1);
        secp256k1_gej_rescale(&pb, &z2);

        /* Associativity: (pa + pb) + pc == pa + (pb + pc) == (sa + sb + sc)*G. */
        secp256k1_gej_add_var(&tmp, &pa, &pb, NULL);
        secp256k1_gej_add_var(&lhs, &tmp, &pc, NULL);
        secp256k1_gej_add_var(&tmp, &pb, &pc, NULL);
        secp256k1_gej_add_var(&rhs, &pa, &tmp, NULL);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &rhs), "rand group assoc", i);
        secp256k1_scalar_add(&ssum, &sa, &sb);
        secp256k1_scalar_add(&ssum, &ssum, &sc);
        secp256k1_ecmult(&tmp, &gj, &zero, &ssum);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &tmp), "rand group scalar sum", i);

        /* CT add_ge == VT add_ge_var == add_zinv_var == add_var. */
        secp256k1_gej_add_ge(&lhs, &pa, &gb);
        secp256k1_gej_add_ge_var(&rhs, &pa, &gb, NULL);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &rhs), "rand group add_ge == add_ge_var", i);
        secp256k1_gej_add_var(&tmp, &pa, &pb, NULL);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &tmp), "rand group add_ge == add_var", i);
        secp256k1_fe_inv_var(&zinv, &z2);
        {
            secp256k1_ge gb_scaled;
            gb_scaled.x = pb.x;
            gb_scaled.y = pb.y;
            gb_scaled.infinity = 0;
            secp256k1_gej_add_zinv_var(&rhs, &pa, &gb_scaled, &zinv);
            CHECK_T(secp256k1_gej_eq_var(&lhs, &rhs), "rand group add_zinv_var", i);
        }

        /* CT double == VT double_var == add_ge(pa, ga). */
        secp256k1_gej_double(&lhs, &pa);
        secp256k1_gej_double_var(&rhs, &pa, NULL);
        secp256k1_gej_add_ge(&tmp, &pa, &ga);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &rhs), "rand group double == double_var", i);
        CHECK_T(secp256k1_gej_eq_var(&lhs, &tmp), "rand group double == add_ge self", i);

        /* Batch CT vs VT Jacobian->affine conversion. */
        arr_j[0] = pa; arr_j[1] = pb; arr_j[2] = pc;
        secp256k1_ge_set_all_gej(arr_ct, arr_j, 3);
        secp256k1_ge_set_all_gej_var(arr_vt, arr_j, 3);
        CHECK_T(secp256k1_ge_eq_var(&arr_ct[0], &arr_vt[0]) &&
                secp256k1_ge_eq_var(&arr_ct[1], &arr_vt[1]) &&
                secp256k1_ge_eq_var(&arr_ct[2], &arr_vt[2]), "rand group set_all_gej", i);
    }
}

static void test_precomputed_ecmult(void) {
    secp256k1_ge p, q, d2;
    secp256k1_gej gj, acc;
    size_t k, n_entries;
    int i;

    n_entries = ECMULT_TABLE_SIZE(WINDOW_G);

    /* bk_pre_g[0] == G */
    secp256k1_ge_from_storage(&p, &bk_pre_g[0]);
    CHECK_T(secp256k1_ge_eq_var(&p, &secp256k1_ge_const_g), "bk_pre_g[0] == G", 0);

    /* Walk every entry: bk_pre_g[k] == (2*k + 1) * G */
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
    secp256k1_gej_double_var(&acc, &gj, NULL);
    secp256k1_ge_set_gej_var(&d2, &acc);
    acc = gj;
    for (k = 1; k < n_entries; k++) {
        secp256k1_gej_add_ge_var(&acc, &acc, &d2, NULL);
        secp256k1_ge_from_storage(&p, &bk_pre_g[k]);
        CHECK_T(secp256k1_gej_eq_ge_var(&acc, &p), "bk_pre_g[k] == (2k+1)G", k);
    }

    /* bk_pre_g_split[0] == 2^BK_SC_SPLIT_G4 * G */
    acc = gj;
    for (i = 0; i < BK_SC_SPLIT_G4; i++) {
        secp256k1_gej_double_var(&acc, &acc, NULL);
    }
    secp256k1_ge_from_storage(&q, &bk_pre_g_split[0]);
    CHECK_T(secp256k1_gej_eq_ge_var(&acc, &q), "bk_pre_g_split[0] == 2^S*G", 0);

    /* Walk every entry: bk_pre_g_split[k] == (2*k + 1) * 2^BK_SC_SPLIT_G4 * G */
    secp256k1_gej_double_var(&gj, &acc, NULL);
    secp256k1_ge_set_gej_var(&d2, &gj);
    for (k = 1; k < n_entries; k++) {
        secp256k1_gej_add_ge_var(&acc, &acc, &d2, NULL);
        secp256k1_ge_from_storage(&p, &bk_pre_g_split[k]);
        CHECK_T(secp256k1_gej_eq_ge_var(&acc, &p), "bk_pre_g_split[k]", k);
    }
}

static void test_err_cb(const char *msg, void *data) {
    int *count = (int *)data;
    (void)msg;
    (*count)++;
}

static void test_scratch(void) {
    int err_count = 0;
    secp256k1_callback cb;
    secp256k1_scratch *s;
    size_t cp1, cp2, max_alloc;
    void *p1, *p2, *p3;
    unsigned char *bytes;
    size_t i;
    /* Ensure bk/src/scratch.h (curve-specific struct tag) was included, not upstream's. */
    STATIC_ASSERT(sizeof(struct BK_SCRATCH_SPACE_STRUCT) == sizeof(secp256k1_scratch));

    cb.fn = test_err_cb;
    cb.data = &err_count;

    s = secp256k1_scratch_create(&cb, 4096);
    CHECK_T(s != NULL, "scratch_create", 0);
    max_alloc = secp256k1_scratch_max_allocation(&cb, s, 4);
    CHECK_T(max_alloc > 0 && max_alloc <= 4096, "scratch_max_allocation", 0);

    cp1 = secp256k1_scratch_checkpoint(&cb, s);
    CHECK_T(cp1 == 0, "scratch initial checkpoint", 0);

    p1 = secp256k1_scratch_alloc(&cb, s, 100);
    CHECK_T(p1 != NULL, "scratch_alloc 100", 0);
    bytes = (unsigned char *)p1;
    for (i = 0; i < 100; i++) {
        CHECK_T(bytes[i] == 0, "scratch_alloc zeroed", i);
        bytes[i] = 0xa5;
    }

    cp2 = secp256k1_scratch_checkpoint(&cb, s);
    CHECK_T(cp2 >= 100, "scratch second checkpoint", 0);

    p2 = secp256k1_scratch_alloc(&cb, s, 4097);
    CHECK_T(p2 == NULL, "scratch_alloc overflow returns NULL", 0);
    p3 = secp256k1_scratch_alloc(&cb, s, SIZE_MAX);
    CHECK_T(p3 == NULL, "scratch_alloc SIZE_MAX returns NULL", 0);

    secp256k1_scratch_apply_checkpoint(&cb, s, cp2);
    secp256k1_scratch_apply_checkpoint(&cb, s, cp1);
    CHECK_T(err_count == 0, "scratch no unexpected errors", 0);

    /* Invalid checkpoint invokes error callback. */
    secp256k1_scratch_apply_checkpoint(&cb, s, 100);
    CHECK_T(err_count == 1, "scratch invalid checkpoint error", 0);

    /* Corrupt magic invokes error callback without freeing. */
    s->magic[0] ^= 1;
    CHECK_T(secp256k1_scratch_alloc(&cb, s, 16) == NULL, "scratch bad magic alloc", 0);
    CHECK_T(err_count == 2, "scratch bad magic error", 0);
    s->magic[0] ^= 1;

    secp256k1_scratch_destroy(&cb, s);
    CHECK_T(err_count == 2, "scratch destroy clean", 0);
}

static void test_rng_scalar(secp256k1_scalar *r) {
    unsigned char buf[BK_FE_BYTES];
    bk_testrand_bytes_test(buf, sizeof(buf));
    secp256k1_scalar_set_bytes(r, buf, NULL);
}

static void test_wnaf_fixed(void) {
    int w;
    secp256k1_scalar cases[8];
    int n_cases = 0;
    int c;

    secp256k1_scalar_set_int(&cases[n_cases++], 0);
    secp256k1_scalar_set_int(&cases[n_cases++], 1);
    secp256k1_scalar_set_int(&cases[n_cases++], 2);
    /* 2^(WNAF_BITS - 1) */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS - 1, 1);
    n_cases++;
    /* 2^WNAF_BITS - 1 */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS, 1);
    {
        secp256k1_scalar neg1;
        secp256k1_scalar_set_int(&neg1, 1);
        secp256k1_scalar_negate(&neg1, &neg1);
        secp256k1_scalar_add(&cases[n_cases], &cases[n_cases], &neg1);
    }
    n_cases++;
    /* 2^WNAF_BITS - 2 */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS, 1);
    {
        secp256k1_scalar neg2;
        secp256k1_scalar_set_int(&neg2, 2);
        secp256k1_scalar_negate(&neg2, &neg2);
        secp256k1_scalar_add(&cases[n_cases], &cases[n_cases], &neg2);
    }
    n_cases++;
    /* Two random scalars masked below 2^WNAF_BITS. */
    while (n_cases < 8) {
        secp256k1_scalar s, s1, s2;
        test_rng_scalar(&s);
        secp256k1_scalar_split_lambda(&s1, &s2, &s);
        if (secp256k1_scalar_is_high(&s1)) {
            secp256k1_scalar_negate(&s1, &s1);
        }
        cases[n_cases++] = s1;
    }

    for (w = 2; w <= PIPPENGER_MAX_BUCKET_WINDOW + 1; w++) {
        int n_wnaf = WNAF_SIZE(w);
        int wnaf[WNAF_BITS];
        for (c = 0; c < n_cases; c++) {
            int skew = secp256k1_wnaf_fixed(wnaf, &cases[c], w);
            secp256k1_scalar acc, pow2w, term;
            int i;
            CHECK_T(skew == 0 || skew == 1, "wnaf_fixed skew range", c * 32 + w);
            secp256k1_scalar_set_int(&acc, 0);
            secp256k1_scalar_set_int(&pow2w, 1U << w);
            for (i = n_wnaf - 1; i >= 0; i--) {
                int d = wnaf[i];
                CHECK_T(d == 0 || ((d & 1) != 0 && d > -(1 << w) && d < (1 << w)), "wnaf_fixed digit range", i);
                secp256k1_scalar_mul(&acc, &acc, &pow2w);
                if (d > 0) {
                    secp256k1_scalar_set_int(&term, (unsigned int)d);
                    secp256k1_scalar_add(&acc, &acc, &term);
                } else if (d < 0) {
                    secp256k1_scalar_set_int(&term, (unsigned int)(-d));
                    secp256k1_scalar_negate(&term, &term);
                    secp256k1_scalar_add(&acc, &acc, &term);
                }
            }
            if (skew) {
                secp256k1_scalar_set_int(&term, 1);
                secp256k1_scalar_negate(&term, &term);
                secp256k1_scalar_add(&acc, &acc, &term);
            }
            CHECK_T(secp256k1_scalar_eq(&acc, &cases[c]), "wnaf_fixed reconstruction", c * 32 + w);
        }
    }
}

typedef struct {
    const secp256k1_scalar *sc;
    const secp256k1_ge *pt;
    size_t fail_at;
} test_multi_data;

static int test_multi_cb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *data) {
    const test_multi_data *d = (const test_multi_data *)data;
    if (idx == d->fail_at) {
        return 0;
    }
    *sc = d->sc[idx];
    *pt = d->pt[idx];
    return 1;
}

static void test_ecmult_multi(void) {
    enum { MAX_N = 200 };
    static const size_t sizes[] = {0, 1, 2, 5, 17, 50, 88, 95, 130, 200};
    secp256k1_scalar sc[MAX_N];
    secp256k1_scalar dlog[MAX_N];
    secp256k1_ge pt[MAX_N];
    secp256k1_scalar g_sc;
    int err_count = 0;
    secp256k1_callback cb;
    secp256k1_scratch *scratch_large, *scratch_pipp_batch, *scratch_small, *scratch_tiny;
    size_t pipp_batch_sz, pipp_max;
    size_t i, s_idx;

    cb.fn = test_err_cb;
    cb.data = &err_count;

    /* Prepare MAX_N test (scalar, point = dlog * G) pairs, including zeros & infinities. */
    {
        secp256k1_gej cur, gj;
        secp256k1_scalar step;
        secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
        test_rng_scalar(&g_sc);
        test_rng_scalar(&step);
        secp256k1_gej_set_infinity(&cur);
        for (i = 0; i < MAX_N; i++) {
            test_rng_scalar(&sc[i]);
            if (i % 13 == 3) {
                /* Zero scalar */
                secp256k1_scalar_set_int(&sc[i], 0);
            } else if (i % 13 == 7) {
                /* n - 1 */
                secp256k1_scalar_set_int(&sc[i], 1);
                secp256k1_scalar_negate(&sc[i], &sc[i]);
            }
            if (i % 17 == 5) {
                /* Infinity point */
                secp256k1_scalar_set_int(&dlog[i], 0);
                secp256k1_ge_set_infinity(&pt[i]);
            } else {
                secp256k1_scalar_set_int(&dlog[i], (unsigned int)(i + 1));
                secp256k1_scalar_mul(&dlog[i], &dlog[i], &step);
                secp256k1_ecmult(&cur, &gj, &secp256k1_scalar_zero, &dlog[i]);
                secp256k1_ge_set_gej_var(&pt[i], &cur);
            }
        }
    }

    /* Size scratch_pipp_batch so pippenger_max_points is in [THRESHOLD, 120],
     * exercising multi-batch Pippenger on n = 200. */
    pipp_batch_sz = secp256k1_pippenger_scratch_size(100, secp256k1_pippenger_bucket_window(100))
                    + PIPPENGER_SCRATCH_OBJECTS * ALIGNMENT;
    scratch_large = secp256k1_scratch_create(&cb, 4 * 1024 * 1024);
    scratch_pipp_batch = secp256k1_scratch_create(&cb, pipp_batch_sz);
    scratch_small = secp256k1_scratch_create(&cb, 64 * 1024);
    scratch_tiny = secp256k1_scratch_create(&cb, 64);
    CHECK_T(scratch_large != NULL && scratch_pipp_batch != NULL && scratch_small != NULL && scratch_tiny != NULL, "multi scratch create", 0);
    pipp_max = secp256k1_pippenger_max_points(&cb, scratch_pipp_batch);
    CHECK_T(pipp_max >= ECMULT_PIPPENGER_THRESHOLD && pipp_max < MAX_N, "multi pippenger batch cap", pipp_max);
    CHECK_T(CEIL_DIV((size_t)MAX_N, CEIL_DIV((size_t)MAX_N, pipp_max)) >= ECMULT_PIPPENGER_THRESHOLD, "multi pippenger batch threshold", pipp_max);

    for (s_idx = 0; s_idx < sizeof(sizes) / sizeof(sizes[0]); s_idx++) {
        size_t n = sizes[s_idx];
        int use_g;
        for (use_g = 0; use_g <= 1; use_g++) {
            const secp256k1_scalar *inp_g = use_g ? &g_sc : NULL;
            secp256k1_scalar total;
            secp256k1_gej expected, r_null, r_large, r_small, r_tiny, r_strauss, r_pipp;
            test_multi_data md;

            md.sc = sc;
            md.pt = pt;
            md.fail_at = SIZE_MAX;

            /* Ground truth: total * G */
            if (use_g) {
                total = g_sc;
            } else {
                secp256k1_scalar_set_int(&total, 0);
            }
            for (i = 0; i < n; i++) {
                secp256k1_scalar term;
                secp256k1_scalar_mul(&term, &sc[i], &dlog[i]);
                secp256k1_scalar_add(&total, &total, &term);
            }
            secp256k1_gej_set_infinity(&expected);
            secp256k1_ecmult(&expected, &expected, &secp256k1_scalar_zero, &total);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r_null, inp_g, test_multi_cb, &md, n) == 1, "multi NULL scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_null, &expected), "multi NULL scratch eq", n);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_large, &r_large, inp_g, test_multi_cb, &md, n) == 1, "multi large scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_large, &expected), "multi large scratch eq", n);

            if (n == MAX_N) {
                secp256k1_gej r_pbatch;
                CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_pipp_batch, &r_pbatch, inp_g, test_multi_cb, &md, n) == 1, "multi pippenger batched", n);
                CHECK_T(secp256k1_gej_eq_var(&r_pbatch, &expected), "multi pippenger batched eq", n);
            }

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_small, &r_small, inp_g, test_multi_cb, &md, n) == 1, "multi small scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_small, &expected), "multi small scratch eq", n);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_tiny, &r_tiny, inp_g, test_multi_cb, &md, n) == 1, "multi tiny scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_tiny, &expected), "multi tiny scratch eq", n);

            CHECK_T(secp256k1_ecmult_strauss_batch_single(&cb, scratch_large, &r_strauss, inp_g, test_multi_cb, &md, n) == 1, "strauss single", n);
            CHECK_T(secp256k1_gej_eq_var(&r_strauss, &expected), "strauss single eq", n);

            CHECK_T(secp256k1_ecmult_pippenger_batch_single(&cb, scratch_large, &r_pipp, inp_g, test_multi_cb, &md, n) == 1, "pippenger single", n);
            CHECK_T(secp256k1_gej_eq_var(&r_pipp, &expected), "pippenger single eq", n);
        }
    }

    /* Cancellation to infinity: P + (-1)*P == O across all algorithms. */
    {
        secp256k1_scalar c_sc[2];
        secp256k1_ge c_pt[2];
        secp256k1_gej r1, r2, r3;
        test_multi_data md;
        secp256k1_scalar_set_int(&c_sc[0], 1);
        secp256k1_scalar_set_int(&c_sc[1], 1);
        secp256k1_scalar_negate(&c_sc[1], &c_sc[1]);
        c_pt[0] = pt[0];
        c_pt[1] = pt[0];
        md.sc = c_sc;
        md.pt = c_pt;
        md.fail_at = SIZE_MAX;
        CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r1, NULL, test_multi_cb, &md, 2) == 1, "multi cancel simple", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r1), "multi cancel simple inf", 0);
        CHECK_T(secp256k1_ecmult_strauss_batch_single(&cb, scratch_large, &r2, NULL, test_multi_cb, &md, 2) == 1, "multi cancel strauss", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r2), "multi cancel strauss inf", 0);
        CHECK_T(secp256k1_ecmult_pippenger_batch_single(&cb, scratch_large, &r3, NULL, test_multi_cb, &md, 2) == 1, "multi cancel pippenger", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r3), "multi cancel pippenger inf", 0);
    }

    /* Callback failure returns 0 and restores scratch checkpoints cleanly. */
    {
        size_t fail_cases[] = {0, 10, 94};
        size_t fc;
        for (fc = 0; fc < sizeof(fail_cases) / sizeof(fail_cases[0]); fc++) {
            secp256k1_gej r;
            test_multi_data md;
            md.sc = sc;
            md.pt = pt;
            md.fail_at = fail_cases[fc];
            CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail simple", fc);
            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_large, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail pippenger", fc);
            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_small, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail strauss", fc);
        }
    }

    /* Pippenger bucket_window / bucket_window_inv across all thresholds, batch-size helper
     * edge cases, tiny-scratch rollback, mid-scratch Strauss->simple fallback, and n=1300
     * Pippenger (exercising bucket window 9). */
    {
        static const size_t win_ns[] = { 0, 1, 4, 20, 57, 136, 235, 1260, 4420, 7880, 16050, 20000 };
        size_t wi, nb = 99, nbp = 99;
        secp256k1_gej r_tmp;
        test_multi_data md;
        md.sc = sc;
        md.pt = pt;
        md.fail_at = SIZE_MAX;

        for (wi = 0; wi < sizeof(win_ns) / sizeof(win_ns[0]); wi++) {
            int w = secp256k1_pippenger_bucket_window(win_ns[wi]);
            CHECK_T(w >= 1 && w <= PIPPENGER_MAX_BUCKET_WINDOW, "pippenger_bucket_window range", wi);
            CHECK_T(secp256k1_pippenger_bucket_window_inv(w) >= win_ns[wi], "pippenger_bucket_window_inv >= n", wi);
        }
        CHECK_T(secp256k1_pippenger_bucket_window_inv(0) == 0, "pippenger_bucket_window_inv(0)", 0);
        CHECK_T(secp256k1_pippenger_bucket_window_inv(11) == 16050, "pippenger_bucket_window_inv(11)", 0);
        CHECK_T(secp256k1_pippenger_bucket_window_inv(PIPPENGER_MAX_BUCKET_WINDOW) == SIZE_MAX, "pippenger_bucket_window_inv(max)", 0);

        CHECK_T(secp256k1_ecmult_multi_batch_size_helper(&nb, &nbp, 0, 10) == 0, "batch_size_helper max=0", 0);
        CHECK_T(secp256k1_ecmult_multi_batch_size_helper(&nb, &nbp, ECMULT_MAX_POINTS_PER_BATCH + 100, 0) == 1 && nb == 0 && nbp == 0, "batch_size_helper n=0 clamp", 0);

        /* Direct batch_single calls with tiny scratch hit scratch-allocation failure + checkpoint rollback. */
        CHECK_T(secp256k1_ecmult_strauss_batch_single(&cb, scratch_tiny, &r_tmp, &g_sc, test_multi_cb, &md, 5) == 0, "strauss tiny scratch fails", 0);
        CHECK_T(secp256k1_ecmult_pippenger_batch_single(&cb, scratch_tiny, &r_tmp, &g_sc, test_multi_cb, &md, 5) == 0, "pippenger tiny scratch fails", 0);
        /* Scratch boundary tests for simple vs Strauss dispatch (n = 4 < ECMULT_PIPPENGER_THRESHOLD):
         * zero-size scratch, exact min(pipp1, strauss1), and exact max(pipp1, strauss1) exercise
         * every simple/Strauss fallback and entry boundary on both bk383 and bk511.
         * (Pippenger dispatch at n >= ECMULT_PIPPENGER_THRESHOLD is covered by n = 95 and n = 1300.) */
        {
            size_t pipp1 = secp256k1_pippenger_scratch_size(1, 1) + PIPPENGER_SCRATCH_OBJECTS * ALIGNMENT;
            size_t strauss1 = secp256k1_strauss_scratch_size(1) + STRAUSS_SCRATCH_OBJECTS * ALIGNMENT;
            size_t sizes[3];
            size_t si;
            secp256k1_gej expected_mid;
            secp256k1_scalar tot_mid = g_sc, term;

            for (wi = 0; wi < 4; wi++) {
                secp256k1_scalar_mul(&term, &sc[wi], &dlog[wi]);
                secp256k1_scalar_add(&tot_mid, &tot_mid, &term);
            }
            secp256k1_gej_set_infinity(&expected_mid);
            secp256k1_ecmult(&expected_mid, &expected_mid, &secp256k1_scalar_zero, &tot_mid);

            sizes[0] = 0;
            sizes[1] = pipp1 < strauss1 ? pipp1 : strauss1;
            sizes[2] = pipp1 > strauss1 ? pipp1 : strauss1;
            for (si = 0; si < 3; si++) {
                secp256k1_scratch *scratch_bnd = secp256k1_scratch_create(&cb, sizes[si]);
                CHECK_T(scratch_bnd != NULL, "multi bnd scratch create", si);
                if (si == 0) {
                    CHECK_T(secp256k1_pippenger_max_points(&cb, scratch_bnd) == 0, "multi zero scratch pipp==0", 0);
                    CHECK_T(secp256k1_strauss_max_points(&cb, scratch_bnd) == 0, "multi zero scratch strauss==0", 0);
                } else if (si == 1 && pipp1 < strauss1) {
                    CHECK_T(secp256k1_pippenger_max_points(&cb, scratch_bnd) >= 1 &&
                            secp256k1_strauss_max_points(&cb, scratch_bnd) == 0, "multi mid hits strauss->simple", 0);
                }
                CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_bnd, &r_tmp, &g_sc, test_multi_cb, &md, 4) == 1, "multi bnd scratch ok", si);
                CHECK_T(secp256k1_gej_eq_var(&r_tmp, &expected_mid), "multi bnd scratch eq", si);
                secp256k1_scratch_destroy(&cb, scratch_bnd);
            }
        }
        /* Pippenger with n = 1300 (repeating our 200 points mod 200 -> exact bucket_window 9). */
        {
            enum { BIG_N = 1300 };
            secp256k1_scalar *big_sc = (secp256k1_scalar *)malloc(sizeof(*big_sc) * BIG_N);
            secp256k1_ge *big_pt = (secp256k1_ge *)malloc(sizeof(*big_pt) * BIG_N);
            secp256k1_scalar big_tot = g_sc, term;
            secp256k1_gej big_exp, big_got;
            test_multi_data big_md;
            CHECK_T(big_sc != NULL && big_pt != NULL, "multi big malloc", 0);
            for (wi = 0; wi < BIG_N; wi++) {
                size_t src_i = wi % MAX_N;
                big_sc[wi] = sc[src_i];
                big_pt[wi] = pt[src_i];
                secp256k1_scalar_mul(&term, &big_sc[wi], &dlog[src_i]);
                secp256k1_scalar_add(&big_tot, &big_tot, &term);
            }
            secp256k1_gej_set_infinity(&big_exp);
            secp256k1_ecmult(&big_exp, &big_exp, &secp256k1_scalar_zero, &big_tot);
            big_md.sc = big_sc;
            big_md.pt = big_pt;
            big_md.fail_at = SIZE_MAX;
            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_large, &big_got, &g_sc, test_multi_cb, &big_md, BIG_N) == 1, "multi pippenger n=1300", 0);
            CHECK_T(secp256k1_gej_eq_var(&big_got, &big_exp), "multi pippenger n=1300 eq", 0);
            free(big_pt);
            free(big_sc);
        }
        err_count = 0;
    }

    secp256k1_scratch_destroy(&cb, scratch_tiny);
    secp256k1_scratch_destroy(&cb, scratch_small);
    secp256k1_scratch_destroy(&cb, scratch_pipp_batch);
    secp256k1_scratch_destroy(&cb, scratch_large);
    CHECK_T(err_count == 0, "multi no scratch errors", 0);
}

static void test_ecmult_gen(void) {
    secp256k1_hash_ctx hctx;
    secp256k1_ecmult_gen_context ctx;
    secp256k1_gej gj;
    secp256k1_scalar cases[40];
    int n_cases = 0;
    int round, i;

    secp256k1_hash_ctx_init(&hctx);
    secp256k1_ecmult_gen_context_build(&ctx, &hctx);
    CHECK_T(secp256k1_ecmult_gen_context_is_built(&ctx) == 1, "ecmult_gen built", 0);
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);

    /* Edge scalars: 0, 1, 2, n-1, n-2, lambda, -lambda, 2^HALF_BITS, random. */
    secp256k1_scalar_set_int(&cases[n_cases++], 0);
    secp256k1_scalar_set_int(&cases[n_cases++], 1);
    secp256k1_scalar_set_int(&cases[n_cases++], 2);
    secp256k1_scalar_set_int(&cases[n_cases], 1);
    secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases]);
    n_cases++;
    secp256k1_scalar_set_int(&cases[n_cases], 2);
    secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases]);
    n_cases++;
    {
        static const uint64_t lam[BK_SC_WORDS] = BK_SC_LAMBDA;
        for (i = 0; i < BK_SC_WORDS; i++) cases[n_cases].d[i] = lam[i];
        n_cases++;
        secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases - 1]);
        n_cases++;
    }
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], BK_SC_HALF_BITS, 1);
    n_cases++;
    while (n_cases < 40) {
        test_rng_scalar(&cases[n_cases++]);
    }

    /* Test unblinded, two chained random blindings, blinding effectiveness,
     * edge cases gn + scalar_offset in {-1, 0, 1}, and idempotent reset. */
    {
        secp256k1_scalar prev_soff = ctx.scalar_offset;
        secp256k1_ge prev_goff = ctx.ge_offset;
        secp256k1_gej rj_unblinded, rj_blinded;

        secp256k1_ecmult_gen_gej(&ctx, &rj_unblinded, &secp256k1_scalar_one);

        for (round = 0; round < 4; round++) {
            if (round == 1 || round == 2) {
                unsigned char seed[32];
                bk_testrand_bytes(seed, sizeof(seed));
                secp256k1_ecmult_gen_blind(&ctx, &hctx, seed);
                /* Verify blinding actually mutates internal offsets and Jacobian representation. */
                CHECK_T(!secp256k1_scalar_eq(&ctx.scalar_offset, &prev_soff), "ecmult_gen blind changes scalar_offset", round);
                CHECK_T(!secp256k1_ge_eq_var(&ctx.ge_offset, &prev_goff), "ecmult_gen blind changes ge_offset", round);
                secp256k1_ecmult_gen_gej(&ctx, &rj_blinded, &secp256k1_scalar_one);
                CHECK_T(secp256k1_gej_eq_var(&rj_blinded, &rj_unblinded), "ecmult_gen blind affine eq", round);
                CHECK_T(!secp256k1_fe_equal(&rj_blinded.z, &rj_unblinded.z), "ecmult_gen blind changes Z", round);
                prev_soff = ctx.scalar_offset;
                prev_goff = ctx.ge_offset;
            } else if (round == 3) {
                secp256k1_scalar reset_soff;
                secp256k1_ge reset_goff;
                secp256k1_ecmult_gen_blind(&ctx, &hctx, NULL);
                reset_soff = ctx.scalar_offset;
                reset_goff = ctx.ge_offset;
                /* Second reset must be idempotent. */
                secp256k1_ecmult_gen_blind(&ctx, &hctx, NULL);
                CHECK_T(secp256k1_scalar_eq(&ctx.scalar_offset, &reset_soff), "ecmult_gen reset scalar idempotent", 0);
                CHECK_T(secp256k1_ge_eq_var(&ctx.ge_offset, &reset_goff), "ecmult_gen reset ge idempotent", 0);
            }

            for (i = 0; i < n_cases; i++) {
                secp256k1_gej rj, expected;
                secp256k1_ge rge;
                secp256k1_ecmult(&expected, &gj, &secp256k1_scalar_zero, &cases[i]);
                secp256k1_ecmult_gen_gej(&ctx, &rj, &cases[i]);
                CHECK_T(secp256k1_gej_eq_var(&rj, &expected), "ecmult_gen_gej", round * 100 + i);
                secp256k1_ecmult_gen_ge(&ctx, &rge, &cases[i]);
                CHECK_T(secp256k1_gej_eq_ge_var(&expected, &rge), "ecmult_gen_ge", round * 100 + i);
            }

            /* Edge cases where gn + scalar_offset in {-1, 0, 1}. */
            {
                int delta;
                for (delta = -1; delta <= 1; delta++) {
                    secp256k1_scalar gn, dsc, neg_soff;
                    secp256k1_gej rj, expected;
                    secp256k1_scalar_negate(&neg_soff, &ctx.scalar_offset);
                    if (delta < 0) {
                        secp256k1_scalar_set_int(&dsc, 1);
                        secp256k1_scalar_negate(&dsc, &dsc);
                    } else {
                        secp256k1_scalar_set_int(&dsc, (unsigned int)delta);
                    }
                    secp256k1_scalar_add(&gn, &neg_soff, &dsc);
                    secp256k1_ecmult(&expected, &gj, &secp256k1_scalar_zero, &gn);
                    secp256k1_ecmult_gen_gej(&ctx, &rj, &gn);
                    CHECK_T(secp256k1_gej_eq_var(&rj, &expected), "ecmult_gen edge gn+soff", round * 10 + delta + 1);
                }
            }
        }
    }

    secp256k1_ecmult_gen_context_clear(&ctx);
    CHECK_T(secp256k1_ecmult_gen_context_is_built(&ctx) == 0, "ecmult_gen cleared", 0);
}

static void test_ecmult_const(void) {
    secp256k1_ge pts[4];
    secp256k1_scalar scalars[32];
    int n_sc = 0;
    int p_idx, s_idx;

    /* Prepare test points: G, -G, lambda*G, random*G. */
    pts[0] = secp256k1_ge_const_g;
    secp256k1_ge_neg(&pts[1], &secp256k1_ge_const_g);
    secp256k1_ge_mul_lambda(&pts[2], &secp256k1_ge_const_g);
    {
        secp256k1_scalar rk;
        secp256k1_gej rj, gj;
        test_rng_scalar(&rk);
        secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
        secp256k1_ecmult(&rj, &gj, &secp256k1_scalar_zero, &rk);
        secp256k1_ge_set_gej_var(&pts[3], &rj);
    }

    /* Edge scalars: 0, 1, 2, n-1, K, -K, S_OFFSET, -S_OFFSET, random. */
    secp256k1_scalar_set_int(&scalars[n_sc++], 0);
    secp256k1_scalar_set_int(&scalars[n_sc++], 1);
    secp256k1_scalar_set_int(&scalars[n_sc++], 2);
    secp256k1_scalar_set_int(&scalars[n_sc], 1);
    secp256k1_scalar_negate(&scalars[n_sc], &scalars[n_sc]);
    n_sc++;
    scalars[n_sc++] = secp256k1_ecmult_const_K;
    secp256k1_scalar_negate(&scalars[n_sc], &secp256k1_ecmult_const_K);
    n_sc++;
    secp256k1_scalar_set_int(&scalars[n_sc], 0);
    secp256k1_scalar_cadd_bit(&scalars[n_sc], BK_SC_HALF_BITS, 1);
    n_sc++;
    secp256k1_scalar_negate(&scalars[n_sc], &scalars[n_sc - 1]);
    n_sc++;
    while (n_sc < 32) {
        test_rng_scalar(&scalars[n_sc++]);
    }

    /* Infinity base point always yields infinity. */
    {
        secp256k1_ge inf;
        secp256k1_gej r;
        secp256k1_ge_set_infinity(&inf);
        for (s_idx = 0; s_idx < 4; s_idx++) {
            secp256k1_ecmult_const(&r, &inf, &scalars[s_idx]);
            CHECK_T(secp256k1_gej_is_infinity(&r), "ecmult_const inf", s_idx);
        }
    }

    for (p_idx = 0; p_idx < 4; p_idx++) {
        secp256k1_gej aj;
        secp256k1_gej_set_ge(&aj, &pts[p_idx]);
        for (s_idx = 0; s_idx < n_sc; s_idx++) {
            secp256k1_gej r, expected;
            secp256k1_ecmult_const(&r, &pts[p_idx], &scalars[s_idx]);
            secp256k1_ecmult(&expected, &aj, &scalars[s_idx], NULL);
            CHECK_T(secp256k1_gej_eq_var(&r, &expected), "ecmult_const eq", p_idx * 100 + s_idx);
        }
    }

    /* Test secp256k1_ecmult_const_xonly with d == NULL and d != NULL, known_on_curve 0/1. */
    for (p_idx = 0; p_idx < 4; p_idx++) {
        secp256k1_fe d, num;
        secp256k1_gej aj;
        secp256k1_gej_set_ge(&aj, &pts[p_idx]);
        secp256k1_fe_set_int_unchecked(&d, 17 + p_idx * 29);
        secp256k1_fe_mul(&d, &d, &secp256k1_const_beta);
        secp256k1_fe_mul(&num, &pts[p_idx].x, &d);

        for (s_idx = 1; s_idx < 10; s_idx++) {
            secp256k1_gej expected_j;
            secp256k1_ge expected;
            secp256k1_fe rx;
            int known;
            if (secp256k1_scalar_is_zero(&scalars[s_idx])) {
                continue;
            }
            secp256k1_ecmult(&expected_j, &aj, &scalars[s_idx], NULL);
            secp256k1_ge_set_gej_var(&expected, &expected_j);
            for (known = 0; known <= 1; known++) {
                CHECK_T(secp256k1_ecmult_const_xonly(&rx, &pts[p_idx].x, NULL, &scalars[s_idx], known) == 1, "xonly d=NULL ok", s_idx);
                CHECK_T(secp256k1_fe_equal(&rx, &expected.x), "xonly d=NULL eq", s_idx);
                CHECK_T(secp256k1_ecmult_const_xonly(&rx, &num, &d, &scalars[s_idx], known) == 1, "xonly d!=NULL ok", s_idx);
                CHECK_T(secp256k1_fe_equal(&rx, &expected.x), "xonly d!=NULL eq", s_idx);
            }
        }
    }

    /* Off-curve x must return 0 when known_on_curve == 0 (both d == NULL and d != NULL). */
    {
        secp256k1_fe x_bad, d, num, rx;
        int tries = 0;
        secp256k1_fe_set_int(&x_bad, 1);
        while (secp256k1_ge_x_on_curve_var(&x_bad)) {
            secp256k1_fe_add_int(&x_bad, 1);
            secp256k1_fe_normalize_weak(&x_bad);
            tries++;
            CHECK_T(tries < 100, "find off-curve x", tries);
        }
        secp256k1_fe_set_int(&d, 42);
        secp256k1_fe_mul(&d, &d, &secp256k1_const_beta);
        secp256k1_fe_mul(&num, &x_bad, &d);
        CHECK_T(secp256k1_ecmult_const_xonly(&rx, &x_bad, NULL, &scalars[1], 0) == 0, "xonly off-curve d=NULL", 0);
        CHECK_T(secp256k1_ecmult_const_xonly(&rx, &num, &d, &scalars[1], 0) == 0, "xonly off-curve d!=NULL", 0);
    }
}

#ifdef ENABLE_MODULE_SCHNORRSIG
static void test_verify(void) {
    int i;
    for (i = 0; i < TD_BIP_COUNT; i++) {
        int got = verify_case(td_bip[i].pk, td_bip[i].sig, td_bip[i].siglen,
                              td_bip_msgs + td_bip[i].msgoff, td_bip[i].msglen);
        CHECK_T(got == td_bip[i].expect, "BIP test vector", i);
        /* Differential check: 2D fallback must agree with 4D fast path on every
         * syntactically valid BIP vector (including unnormalized negated R.y). */
        if (td_bip[i].siglen == 2 * BK_L) {
            secp256k1_ge pk_ge, r_ge;
            secp256k1_scalar s_sc, e_sc;
            int over = 0;
            secp256k1_scalar_set_bytes(&s_sc, td_bip[i].sig + BK_L, &over);
            if (!over &&
                secp256k1_eckey_pubkey_parse(&pk_ge, td_bip[i].pk, BK_L) &&
                secp256k1_eckey_pubkey_parse(&r_ge, td_bip[i].sig, BK_L)) {
                unsigned char pk_enc[BK_L];
                int got_2d;
                secp256k1_eckey_pubkey_serialize_compressed(&pk_ge, pk_enc);
                bk_schnorrsig_challenge(secp256k1_get_hash_context(BK_FN(context_static)), &e_sc,
                                        td_bip[i].sig, pk_enc,
                                        td_bip_msgs + td_bip[i].msgoff,
                                        td_bip[i].msglen);
                got_2d = bk_schnorr_verify_2d(&r_ge, &pk_ge, &e_sc, &s_sc);
                CHECK_T(got_2d == got, "BIP vector 2D == 4D", i);
            }
        }
    }
    for (i = 0; i < TD_BENCH_COUNT; i++) {
        unsigned char sig[2 * BK_L], msg[32];
        const unsigned char *m = td_bench_msgs + td_bench[i].msgoff;
        CHECK_T(verify_case(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, m, 32), "reference signature", i);
        /* Cross-check 2D fallback against 4D on parsed R (both valid and flipped y-parity). */
        {
            secp256k1_ge pk_ge, r_ge, r_flip;
            secp256k1_scalar s_sc, e_sc;
            unsigned char pk_enc[BK_L], r_enc[BK_L];
            int over = 0;
            secp256k1_scalar_set_bytes(&s_sc, td_bench[i].sig + BK_L, &over);
            CHECK_T(!over, "ref sig s in range", i);
            CHECK_T(secp256k1_eckey_pubkey_parse(&pk_ge, td_bench[i].pk, BK_L) == 1, "ref sig pk parse", i);
            CHECK_T(secp256k1_eckey_pubkey_parse(&r_ge, td_bench[i].sig, BK_L) == 1, "ref sig r parse", i);
            secp256k1_eckey_pubkey_serialize_compressed(&pk_ge, pk_enc);
            bk_schnorrsig_challenge(secp256k1_get_hash_context(BK_FN(context_static)), &e_sc, td_bench[i].sig, pk_enc, m, 32);
            CHECK_T(bk_schnorr_verify_2d(&r_ge, &pk_ge, &e_sc, &s_sc) == 1, "ref sig 2D ok", i);
            memcpy(r_enc, td_bench[i].sig, BK_L);
            r_enc[0] ^= 0x80;
            CHECK_T(secp256k1_eckey_pubkey_parse(&r_flip, r_enc, BK_L) == 1, "ref sig r_flip parse", i);
            CHECK_T(bk_schnorr_verify_2d(&r_flip, &pk_ge, &e_sc, &s_sc) == 0, "ref sig 2D flipped y fails", i);
        }
        memcpy(msg, m, 32);
        msg[i % 32] ^= (unsigned char)(1 << (i % 8));
        CHECK_T(!verify_case(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, msg, 32), "altered message", i);
        memcpy(sig, td_bench[i].sig, 2 * BK_L);
        sig[BK_L + 1 + i % (BK_L - 1)] ^= 1;
        CHECK_T(!verify_case(td_bench[i].pk, sig, 2 * BK_L, m, 32), "altered s", i);
        memcpy(sig, td_bench[i].sig, 2 * BK_L);
        sig[1 + i % (BK_L - 1)] ^= 1;
        CHECK_T(!verify_case(td_bench[i].pk, sig, 2 * BK_L, m, 32), "altered r", i);
    }
}
#endif

static void test_counting_cb(const char *str, void *data) {
    int *count = (int *)data;
    (void)str;
    (*count)++;
}

static size_t test_sha256_count = 0;
static void test_sha256_counting_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    test_sha256_count += n_blocks;
    secp256k1_sha256_transform(state, blocks64, n_blocks);
}

static void test_sha256_broken_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    (void)blocks64;
    (void)n_blocks;
    state[0] ^= 1;
}

static void test_sha256_zero_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    (void)blocks64;
    (void)n_blocks;
    memset(state, 0, 8 * sizeof(uint32_t));
}

static size_t test_sha256_zero_skip = 0;
static void test_sha256_delayed_zero_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    if (test_sha256_zero_skip >= n_blocks) {
        test_sha256_zero_skip -= n_blocks;
        secp256k1_sha256_transform(state, blocks64, n_blocks);
    } else {
        test_sha256_zero_skip = 0;
        memset(state, 0, 8 * sizeof(uint32_t));
    }
}

static int test_nonce_fail(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                           const unsigned char *algo16, void *data, unsigned int attempt) {
    (void)nonce; (void)msg; (void)key; (void)algo16; (void)data; (void)attempt;
    return 0;
}

static int test_nonce_32only(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                             const unsigned char *algo16, void *data, unsigned int attempt) {
    size_t i;
    (void)msg; (void)key; (void)algo16; (void)data; (void)attempt;
    /* Simulates passing a 32-byte secp256k1 callback leaving [32, BK_L) untouched. */
    for (i = 0; i < 32; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    return 1;
}

static int test_nonce_32tail(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                             const unsigned char *algo16, void *data, unsigned int attempt) {
    size_t i;
    (void)msg; (void)key; (void)algo16; (void)data; (void)attempt;
    /* Simulates a buggy trailing 32-byte callback leaving [0, BK_L - 32) untouched. */
    for (i = BK_L - 32; i < BK_L; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    return 1;
}

static int test_nonce_retry(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                            const unsigned char *algo16, void *data, unsigned int attempt) {
    int *calls = (int *)data;
    (void)msg; (void)key; (void)algo16;
    (*calls)++;
    if (attempt == 0) {
        /* Write an all-zero (invalid) nonce on first attempt to test retry path. */
        memset(nonce, 0, BK_L);
        return 1;
    }
    if (attempt == 1) {
        /* Return 0xff..ff (overflow >= n) on second attempt. */
        memset(nonce, 0xff, BK_L);
        return 1;
    }
    memset(nonce, 0, BK_L);
    nonce[BK_L - 1] = 42;
    return 1;
}

static int test_nonce_retry_s0(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                               const unsigned char *algo16, void *data, unsigned int attempt) {
    int *calls = (int *)data;
    (void)msg; (void)key; (void)algo16;
    (*calls)++;
    memset(nonce, 0, BK_L);
    /* attempt 0 returns k = 1 (crafted to yield s == 0 for the caller's message);
     * attempt 1 returns k = 2 which succeeds. */
    nonce[BK_L - 1] = (unsigned char)(attempt == 0 ? 1 : 2);
    return 1;
}

static void test_context_api(void) {
    BK_CONTEXT *ctx, *clone, *pctx, *pclone, static_copy;
    void *buf1, *buf2;
    size_t sz, csz;
    int ecount = 0;
    unsigned char seed[32];
    unsigned char sk[BK_L], msg[BK_L], h1[32], h2[32];
    BK_PUBKEY pk1, pk2;
    BK_ECDSA_SIGNATURE sig1, sig2;
    unsigned char c1[2 * BK_L], c2[2 * BK_L];
    int i;

    BK_FN(selftest)();

    /* Create with NONE, SIGN, VERIFY (deprecated equivalents) and destroy(NULL). */
    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(ctx != NULL, "context_create NONE", 0);
    {
        BK_CONTEXT *csign = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_SIGN);
        BK_CONTEXT *cver = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_VERIFY);
        CHECK_T(csign != NULL && cver != NULL, "context_create SIGN/VERIFY", 0);
        BK_FN(context_destroy)(csign);
        BK_FN(context_destroy)(cver);
    }
    BK_FN(context_destroy)(NULL);
    BK_FN(context_preallocated_destroy)(NULL);

    memset(sk, 0, BK_L);
    sk[BK_L - 1] = 7;
    memset(msg, 0x33, BK_L);

    /* Preallocated create / clone / destroy + actual sign & verify through them. */
    sz = BK_FN(context_preallocated_size)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(sz > 0, "preallocated_size", 0);
    csz = BK_FN(context_preallocated_clone_size)(ctx);
    CHECK_T(csz == sz, "preallocated_clone_size", 0);
    buf1 = malloc(sz);
    buf2 = malloc(csz);
    CHECK_T(buf1 != NULL && buf2 != NULL, "malloc prealloc", 0);
    pctx = BK_FN(context_preallocated_create)(buf1, BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(pctx == (BK_CONTEXT *)buf1, "preallocated_create", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(pctx, &pk1, sk) == 1, "prealloc pubkey_create", 0);
    CHECK_T(BK_FN(ecdsa_sign)(pctx, &sig1, msg, sk, NULL, NULL) == 1, "prealloc ecdsa_sign", 0);
    pclone = BK_FN(context_preallocated_clone)(pctx, buf2);
    CHECK_T(pclone == (BK_CONTEXT *)buf2, "preallocated_clone", 0);
    CHECK_T(BK_FN(ecdsa_verify)(pclone, &sig1, msg, &pk1) == 1, "prealloc clone verify", 0);
    BK_FN(context_preallocated_destroy)(pclone);
    BK_FN(context_preallocated_destroy)(pctx);
    free(buf2);
    free(buf1);

    /* Copy of static context allows installing callbacks for testing illegal-arg paths. */
    static_copy = *BK_FN(context_static);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    BK_FN(context_set_error_callback)(&static_copy, test_counting_cb, &ecount);

    /* Operations requiring a proper context must trigger illegal_callback on static_copy. */
    ecount = 0;
    CHECK_T(BK_FN(context_preallocated_clone_size)(&static_copy) == 0 && ecount == 1, "clone_size on static", 0);
    CHECK_T(BK_FN(context_clone)(&static_copy) == NULL && ecount == 2, "clone on static", 0);
    CHECK_T(BK_FN(context_randomize)(&static_copy, NULL) == 0 && ecount == 3, "randomize on static", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(&static_copy, &pk1, sk) == 0 && ecount == 4, "pubkey_create on static", 0);
    CHECK_T(BK_FN(ecdsa_sign)(&static_copy, &sig1, msg, sk, NULL, NULL) == 0 && ecount == 5, "ecdsa_sign on static", 0);
    BK_FN(context_set_sha256_compression)(&static_copy, test_sha256_counting_compression);
    CHECK_T(ecount == 6, "set_sha256_compression on static", 0);

    /* Context randomization preserves deterministic results. */
    for (i = 0; i < 32; i++) {
        seed[i] = (unsigned char)(i * 13 + 5);
    }
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk1, sk) == 1, "pubkey_create pre-rand", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig1, msg, sk, NULL, NULL) == 1, "ecdsa_sign pre-rand", 0);
    CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "context_randomize seed", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sk) == 1, "pubkey_create post-rand", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, NULL) == 1, "ecdsa_sign post-rand", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk1, &pk2) == 0, "pubkey same after rand", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c1, &sig1) == 1, "ser c1", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c2, &sig2) == 1, "ser c2", 0);
    CHECK_T(memcmp(c1, c2, sizeof(c1)) == 0, "ecdsa sig same after rand", 0);
    CHECK_T(BK_FN(context_randomize)(ctx, NULL) == 1, "context_randomize NULL", 0);

    /* Custom SHA256 compression callback + broken callback rejection + clone preserves callbacks/SHA256 + reset. */
    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    ecount = 0;
    test_sha256_count = 0;
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    CHECK_T(ecount == 0 && test_sha256_count > 0, "custom sha256 selftest ran", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"tag", 3, (const unsigned char *)"msg", 3) == 1, "tagged_sha256 custom", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in tagged_sha256", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, NULL) == 1, "ecdsa_sign custom sha256", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in ecdsa_sign", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "randomize custom sha256", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in randomize", 0);

    /* Cloned context inherits illegal_callback and custom SHA256, and signs/verifies cleanly. */
    clone = BK_FN(context_clone)(ctx);
    CHECK_T(clone != NULL, "context_clone", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdsa_sign)(clone, &sig2, msg, sk, NULL, NULL) == 1, "clone ecdsa_sign", 0);
    CHECK_T(test_sha256_count > 0, "clone preserved custom sha256", 0);
    CHECK_T(BK_FN(ecdsa_verify)(clone, &sig2, msg, &pk1) == 1, "clone ecdsa_verify", 0);
    ecount = 0;
    CHECK_T(BK_FN(ec_seckey_verify)(clone, NULL) == 0 && ecount == 1, "clone preserved illegal_cb", 0);
    BK_FN(context_destroy)(clone);

    /* NULL-argument illegal-callback coverage across public API. */
    ecount = 0;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, NULL, sk, BK_L) == 0 && ecount == 1, "null parse pk", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, NULL, BK_L) == 0 && ecount == 2, "null parse in", 0);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, NULL, &sz, &pk1, BK_EC_COMPRESSED) == 0 && ecount == 3, "null ser out", 0);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, c1, NULL, &pk1, BK_EC_COMPRESSED) == 0 && ecount == 4, "null ser len", 0);
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, NULL) == 0 && ecount == 5, "null pubkey_negate", 0);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, NULL) == 0 && ecount == 6, "null seckey_negate", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, NULL, sk) == 0 && ecount == 7, "null sk_tweak_add sk", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk, NULL) == 0 && ecount == 8, "null sk_tweak_add tw", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, NULL, sk) == 0 && ecount == 9, "null pk_tweak_add pk", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, NULL) == 0 && ecount == 10, "null pk_tweak_add tw", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, NULL, sk) == 0 && ecount == 11, "null sk_tweak_mul sk", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk, NULL) == 0 && ecount == 12, "null sk_tweak_mul tw", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, NULL, sk) == 0 && ecount == 13, "null pk_tweak_mul pk", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, NULL) == 0 && ecount == 14, "null pk_tweak_mul tw", 0);
    CHECK_T(BK_FN(ec_pubkey_sort)(ctx, NULL, 1) == 0 && ecount == 15, "null pubkey_sort", 0);
    {
        const BK_PUBKEY *null_entry[2];
        null_entry[0] = &pk1;
        null_entry[1] = NULL;
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, null_entry, 2) == 0 && ecount == 16, "null entry pubkey_sort", 0);
    }
    CHECK_T(BK_FN(ecdsa_sign)(ctx, NULL, msg, sk, NULL, NULL) == 0 && ecount == 17, "null ecdsa_sign sig", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, NULL, sk, NULL, NULL) == 0 && ecount == 18, "null ecdsa_sign msg", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, NULL, NULL, NULL) == 0 && ecount == 19, "null ecdsa_sign sk", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, NULL, msg, &pk1) == 0 && ecount == 20, "null ecdsa_verify sig", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig1, NULL, &pk1) == 0 && ecount == 21, "null ecdsa_verify msg", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig1, msg, NULL) == 0 && ecount == 22, "null ecdsa_verify pk", 0);
    CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig2, NULL) == 0 && ecount == 23, "null normalize sigin", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, NULL, c1) == 0 && ecount == 24, "null parse_compact sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, NULL) == 0 && ecount == 25, "null parse_compact in", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, NULL, c1, 8) == 0 && ecount == 26, "null parse_der sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, NULL, 8) == 0 && ecount == 27, "null parse_der in", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, NULL, &sig1) == 0 && ecount == 28, "null ser_compact out", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c1, NULL) == 0 && ecount == 29, "null ser_compact sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, NULL, &sz, &sig1) == 0 && ecount == 30, "null ser_der out", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, c1, NULL, &sig1) == 0 && ecount == 31, "null ser_der len", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, c1, &sz, NULL) == 0 && ecount == 32, "null ser_der sig", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, NULL, (const unsigned char *)"a", 1, (const unsigned char *)"b", 1) == 0 && ecount == 33, "null tagged out", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, NULL, 0, (const unsigned char *)"b", 1) == 0 && ecount == 34, "null tagged tag", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"a", 1, NULL, 0) == 0 && ecount == 35, "null tagged msg", 0);
    ecount = 0;

    /* Broken SHA256 must be rejected via illegal_callback and not installed. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_broken_compression);
    CHECK_T(ecount == 1, "broken sha256 rejected", 0);
    /* Reset to default and confirm identical digest. */
    BK_FN(context_set_sha256_compression)(ctx, NULL);
    test_sha256_count = 0;
    CHECK_T(BK_FN(tagged_sha256)(ctx, h2, (const unsigned char *)"tag", 3, (const unsigned char *)"msg", 3) == 1, "tagged_sha256 default", 0);
    CHECK_T(test_sha256_count == 0, "default sha256 restored", 0);
    CHECK_T(memcmp(h1, h2, 32) == 0, "tagged_sha256 matches", 0);

    /* Verify tagged_sha256 matches manual SHA256(SHA256(tag)||SHA256(tag)||msg). */
    {
        secp256k1_sha256 sha;
        unsigned char th[32], expected[32];
        const secp256k1_hash_ctx *hctx = secp256k1_get_hash_context(ctx);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, (const unsigned char *)"tag", 3);
        secp256k1_sha256_finalize(hctx, &sha, th);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, (const unsigned char *)"msg", 3);
        secp256k1_sha256_finalize(hctx, &sha, expected);
        CHECK_T(memcmp(h2, expected, 32) == 0, "tagged_sha256 exact", 0);

        /* Empty tag and empty msg. */
        CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"", 0, (const unsigned char *)"", 0) == 1, "tagged_sha256 empty", 0);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_finalize(hctx, &sha, th);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_finalize(hctx, &sha, expected);
        CHECK_T(memcmp(h1, expected, 32) == 0, "tagged_sha256 empty exact", 0);
    }

    /* Restore default callbacks via NULL. */
    BK_FN(context_set_illegal_callback)(ctx, NULL, NULL);
    BK_FN(context_set_error_callback)(ctx, NULL, NULL);
    BK_FN(context_destroy)(ctx);
}

static void test_ec_keys_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    int ecount = 0;
    unsigned char sk[BK_L], sk2[BK_L], zero[BK_L], order[BK_L], tweak[BK_L], bad[BK_L];
    unsigned char comp[BK_L], uncomp[2 * BK_L + 1], hybrid[2 * BK_L + 1];
    BK_PUBKEY pk, pk2, pk_neg, pk_comb, pk_zero;
    size_t len;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);

    memset(zero, 0, BK_L);
    memset(bad, 0xff, BK_L);
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        /* order = n - 1 -> valid; increment to get exact n -> invalid. */
        CHECK_T(BK_FN(ec_seckey_verify)(ctx, order) == 1, "seckey n-1 valid", 0);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
        CHECK_T(BK_FN(ec_seckey_verify)(ctx, order) == 0, "seckey n invalid", 0);
    }
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, zero) == 0, "seckey 0 invalid", 0);
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, bad) == 0, "seckey 0xff invalid", 0);

    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 19 + 3);
    }
    sk[0] &= 0x3f;
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, sk) == 1, "seckey random valid", 0);

    /* ec_pubkey_create: invalid seckey returns 0 and zeroes entire pubkey struct. */
    memset(&pk_zero, 0, sizeof(pk_zero));
    memset(&pk, 0xaa, sizeof(pk));
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, zero) == 0, "pubkey_create zero fails", 0);
    CHECK_T(memcmp(&pk, &pk_zero, sizeof(pk)) == 0, "pubkey_create zero clears out", 0);
    memset(&pk, 0xaa, sizeof(pk));
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, order) == 0, "pubkey_create n fails", 0);
    CHECK_T(memcmp(&pk, &pk_zero, sizeof(pk)) == 0, "pubkey_create n clears out", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "pubkey_create valid", 0);

    /* Serialize compressed and uncompressed, parse compressed / uncompressed / hybrid. */
    len = sizeof(comp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk, BK_EC_COMPRESSED) == 1 && len == BK_L, "ser comp", 0);
    len = sizeof(uncomp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, BK_FLAGS_TYPE_COMPRESSION) == 1 && len == 2 * BK_L + 1, "ser uncomp", 0);
    CHECK_T(uncomp[0] == 0x04, "uncomp prefix 0x04", 0);

    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L) == 1, "parse comp", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse comp eq", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 1, "parse uncomp", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse uncomp eq", 0);

    /* Hybrid encoding: 0x06 for even y, 0x07 for odd y. */
    memcpy(hybrid, uncomp, sizeof(hybrid));
    hybrid[0] = (unsigned char)((uncomp[2 * BK_L] & 1) ? 0x07 : 0x06);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 1, "parse hybrid ok", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse hybrid eq", 0);
    /* Wrong hybrid parity must fail. */
    hybrid[0] ^= 1;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 0, "parse hybrid wrong parity fails", 0);
    /* Bad prefix, bad lengths, off-curve point, x >= p, x == 0. */
    hybrid[0] = 0x05;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 0, "parse bad prefix fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L - 1) == 0, "parse short fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L + 1) == 0, "parse bad len fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, zero, BK_L) == 0, "parse x=0 comp fails", 0);
    uncomp[2 * BK_L] ^= 1;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 0, "parse off-curve uncomp fails", 0);
    uncomp[2 * BK_L] ^= 1;
    memset(uncomp + 1, 0xff, BK_L);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 0, "parse x>=p uncomp fails", 0);

    /* Undersized outputlen / bad flags / uninitialized pubkey trigger illegal_callback. */
    ecount = 0;
    len = BK_L - 1;
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk, BK_EC_COMPRESSED) == 0 && ecount == 1, "ser comp too small", 0);
    len = 2 * BK_L;
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, BK_FLAGS_TYPE_COMPRESSION) == 0 && ecount == 2, "ser uncomp too small", 0);
    len = sizeof(uncomp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, 0) == 0 && ecount == 3, "ser bad flags", 0);
    memset(&pk_zero, 0, sizeof(pk_zero));
    len = sizeof(comp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk_zero, BK_EC_COMPRESSED) == 0 && ecount == 4, "ser zero pk", 0);
    /* Invalid (all-zero) pubkey compares strictly < any valid pubkey, and fails negate. */
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_zero, &pk) < 0 && ecount == 5, "cmp zero < valid", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_zero) > 0 && ecount == 6, "cmp valid > zero", 0);
    pk2 = pk_zero;
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk2) == 0 && ecount == 7, "negate zero pk illegal", 0);
    ecount = 0;

    /* Negation: (-sk)*G == -(sk*G), double negation restores original. */
    memcpy(sk2, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 1, "seckey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sk2) == 1, "pubkey_create(-sk)", 0);
    pk_neg = pk;
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "pubkey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_neg) == 0, "(-sk)*G == -(sk*G)", 0);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 1, "seckey_negate 2", 0);
    CHECK_T(memcmp(sk2, sk, BK_L) == 0, "double seckey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "pubkey_negate 2", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_neg, &pk) == 0, "double pubkey_negate", 0);
    memcpy(sk2, order, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_negate invalid zeroes", 0);

    /* Tweak add: (sk + t)*G == sk*G + t*G, t=0 identity, t=-sk fails, t>=n fails. */
    for (i = 0; i < BK_L; i++) {
        tweak[i] = (unsigned char)(i * 7 + 11);
    }
    tweak[0] &= 0x3f;
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, tweak) == 1, "seckey_tweak_add", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, tweak) == 1, "pubkey_tweak_add", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_comb, sk2) == 1, "pubkey_create(sk+t)", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_comb) == 0, "(sk+t)*G == P+t*G", 0);
    /* Tweak 0 is identity. */
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, zero) == 1 && memcmp(sk2, sk, BK_L) == 0, "seckey_tweak_add 0", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, zero) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk) == 0, "pubkey_tweak_add 0", 0);
    /* Tweak -sk gives 0 / infinity -> fails and zeroes. */
    memcpy(tweak, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, tweak) == 1, "negate for tweak", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, tweak) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_add -sk fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, tweak) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_add -sk fails", 0);
    /* Tweak >= n fails and zeroes output. */
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, order) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_add n fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, order) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_add n fails", 0);

    /* Tweak mul: (sk * t)*G == t*(sk*G), t=0 fails, t>=n fails. */
    for (i = 0; i < BK_L; i++) {
        tweak[i] = (unsigned char)(i * 23 + 9);
    }
    tweak[0] &= 0x3f;
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, tweak) == 1, "seckey_tweak_mul", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, tweak) == 1, "pubkey_tweak_mul", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_comb, sk2) == 1, "pubkey_create(sk*t)", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_comb) == 0, "(sk*t)*G == t*P", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, zero) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_mul 0 fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, zero) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_mul 0 fails", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, order) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_mul n fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, order) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_mul n fails", 0);

    /* Combine and sort. */
    {
        BK_PUBKEY pks[5];
        const BK_PUBKEY *ptrs[5];
        unsigned char s[5][BK_L];
        secp256k1_scalar sum, sc;
        unsigned char sum_bytes[BK_L];
        secp256k1_scalar_set_int(&sum, 0);
        for (i = 0; i < 5; i++) {
            int j;
            for (j = 0; j < BK_L; j++) {
                s[i][j] = (unsigned char)((i + 1) * 37 + j * 11);
            }
            s[i][0] &= 0x3f;
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pks[i], s[i]) == 1, "combine create", i);
            ptrs[i] = &pks[i];
            secp256k1_scalar_set_bytes(&sc, s[i], NULL);
            secp256k1_scalar_add(&sum, &sum, &sc);
        }
        secp256k1_scalar_get_bytes(sum_bytes, &sum);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sum_bytes) == 1, "combine expected", 0);
        CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, ptrs, 5) == 1, "combine 5", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_comb, &pk2) == 0, "combine 5 eq", 0);

        /* P + (-P) = O fails and zeroes output. */
        pk_neg = pks[0];
        CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "combine neg", 0);
        {
            const BK_PUBKEY *pair[2];
            pair[0] = &pks[0];
            pair[1] = &pk_neg;
            memset(&pk_comb, 0xaa, sizeof(pk_comb));
            CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, pair, 2) == 0, "combine P+(-P) fails", 0);
            CHECK_T(memcmp(&pk_comb, &pk_zero, sizeof(pk_comb)) == 0, "combine P+(-P) clears out", 0);
        }
        /* n == 0 triggers illegal_callback. */
        ecount = 0;
        CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, ptrs, 0) == 0 && ecount == 1, "combine n=0 illegal", 0);
        /* Uninitialized pubkey in combine triggers illegal_callback and returns 0. */
        {
            const BK_PUBKEY *bad_pair[2];
            bad_pair[0] = &pks[0];
            bad_pair[1] = &pk_zero;
            CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, bad_pair, 2) == 0 && ecount == 2, "combine zero pk illegal", 0);
        }

        /* Sort 5 keys and verify both non-decreasing compressed order and exact permutation. */
        {
            int seen[5] = {0, 0, 0, 0, 0};
            int j;
            CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ptrs, 5) == 1, "pubkey_sort 5", 0);
            for (i = 0; i < 5; i++) {
                int matched = 0;
                for (j = 0; j < 5; j++) {
                    if (ptrs[i] == &pks[j]) {
                        seen[j]++;
                        matched = 1;
                    }
                }
                CHECK_T(matched == 1, "sorted ptr from original set", i);
            }
            for (j = 0; j < 5; j++) {
                CHECK_T(seen[j] == 1, "sorted permutation exact", j);
            }
            for (i = 0; i < 4; i++) {
                unsigned char b0[BK_L], b1[BK_L];
                size_t l0 = BK_L, l1 = BK_L;
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, ptrs[i], ptrs[i + 1]) <= 0, "sorted cmp", i);
                CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, b0, &l0, ptrs[i], BK_EC_COMPRESSED) == 1, "sort ser 0", i);
                CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, b1, &l1, ptrs[i + 1], BK_EC_COMPRESSED) == 1, "sort ser 1", i);
                CHECK_T(memcmp(b0, b1, BK_L) <= 0, "sorted bytes", i);
            }
        }
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ptrs, 0) == 1, "pubkey_sort 0", 0);
    }

    BK_FN(context_destroy)(ctx);
}

static void test_ecdsa_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    unsigned char sk[BK_L], msg[BK_L], extra[32], compact[2 * BK_L], compact2[2 * BK_L];
    unsigned char der[2 * BK_L + 16];
    BK_PUBKEY pk;
    BK_ECDSA_SIGNATURE sig, sig2, sig_high, sig_norm;
    size_t derlen;
    int i;

    CHECK_T(BK_FN(nonce_function_default) == BK_FN(nonce_function_rfc6979), "default noncefp == rfc6979", 0);

    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 29 + 7);
        msg[i] = (unsigned char)(i * 41 + 13);
    }
    sk[0] &= 0x3f;
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "ecdsa pubkey_create", 0);

    /* Basic sign + verify + compact & DER round-trip. */
    for (i = 0; i < 8; i++) {
        msg[BK_L - 1] = (unsigned char)i;
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "ecdsa_sign", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 1, "ecdsa_verify", i);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig) == 0, "ecdsa_sign already low-S", i);

        /* Flip a bit in message -> verify fails. */
        msg[0] ^= 1;
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 0, "ecdsa_verify wrong msg", i);
        msg[0] ^= 1;

        /* Compact round-trip. */
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "ecdsa ser compact", i);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "ecdsa parse compact", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "ecdsa verify compact", i);

        /* DER round-trip. */
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig) == 1, "ecdsa ser der", i);
        CHECK_T(derlen <= (size_t)((4 + 2 * BK_L >= 128 ? 3 : 2) + 4 + 2 * BK_L), "ecdsa der <= max", i);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, der, derlen) == 1, "ecdsa parse der", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "ecdsa verify der", i);
    }

    /* Extra entropy changes signature; custom noncefp failure and retry. */
    memset(extra, 0x5a, sizeof(extra));
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "sign no extra", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, extra) == 1, "sign with extra", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "verify with extra", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "ser no extra", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig2) == 1, "ser extra", 0);
    CHECK_T(memcmp(compact, compact2, sizeof(compact)) != 0, "extra changes sig", 0);

    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_fail, NULL) == 0, "noncefp fail", 0);
    {
        BK_ECDSA_SIGNATURE sig_zero;
        memset(&sig_zero, 0, sizeof(sig_zero));
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_32only, NULL) == 0, "noncefp 32only fails", 0);
        CHECK_T(memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "noncefp 32only clears sig", 0);
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_32tail, NULL) == 0, "noncefp 32tail fails", 0);
        CHECK_T(memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "noncefp 32tail clears sig", 0);
    }
    {
        int calls = 0;
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_retry, &calls) == 1, "noncefp retry ok", 0);
        CHECK_T(calls == 3, "noncefp retry count == 3", calls);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "noncefp retry verify", 0);
    }

    /* ECDSA s == 0 retry path: choose k = 1 (R = G, r = G.x mod n) and msg such
     * that bits2int(msg) == -(r * sk) mod n, forcing s = k^-1 * (z + r*sk) == 0 on
     * attempt 0 and verifying that ecdsa_sign retries with attempt 1 (k = 2). */
    {
        secp256k1_scalar sc_sk, sc_r, sc_z;
        unsigned char gx_bytes[BK_L], z_bytes[BK_L], msg_s0[BK_L];
        int calls = 0;
        size_t bi;
        secp256k1_scalar_set_bytes(&sc_sk, sk, NULL);
        secp256k1_fe_get_bytes(gx_bytes, &secp256k1_ge_const_g.x);
        secp256k1_scalar_set_bytes(&sc_r, gx_bytes, NULL);
        secp256k1_scalar_mul(&sc_z, &sc_r, &sc_sk);
        secp256k1_scalar_negate(&sc_z, &sc_z);
        secp256k1_scalar_get_bytes(z_bytes, &sc_z);
        /* Because n < 2^(8*BK_L - 1), z_bytes[0] < 0x80 and (z << 1) inverts bits2int. */
        for (bi = 0; bi + 1 < BK_L; bi++) {
            msg_s0[bi] = (unsigned char)((z_bytes[bi] << 1) | (z_bytes[bi + 1] >> 7));
        }
        msg_s0[BK_L - 1] = (unsigned char)(z_bytes[BK_L - 1] << 1);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg_s0, sk, test_nonce_retry_s0, &calls) == 1, "ecdsa s==0 retry ok", 0);
        CHECK_T(calls == 2, "ecdsa s==0 retry count == 2", calls);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg_s0, &pk) == 1, "ecdsa s==0 retry verify", 0);
    }

    /* High-S rejection and normalization (including exact half-order boundary). */
    {
        secp256k1_scalar r, s, half_n;
        secp256k1_ecdsa_signature_load(ctx, &r, &s, &sig);
        secp256k1_scalar_negate(&s, &s);
        secp256k1_ecdsa_signature_save(&sig_high, &r, &s);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_high, msg, &pk) == 0, "high-S rejected", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig_high) == 1, "normalize check high", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_high) == 1, "normalize high->low", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_norm, msg, &pk) == 1, "normalized verifies", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_norm) == 0, "normalize low->low", 0);

        /* Exact floor(n/2) vs floor(n/2)+1 boundary. */
        secp256k1_scalar_set_int(&half_n, 1);
        secp256k1_scalar_negate(&half_n, &half_n);
        secp256k1_scalar_half(&half_n, &half_n); /* (n-1)/2 == floor(n/2) */
        secp256k1_ecdsa_signature_save(&sig2, &r, &half_n);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig2) == 0, "floor(n/2) is low", 0);
        secp256k1_scalar_add(&s, &half_n, &secp256k1_scalar_one);
        secp256k1_ecdsa_signature_save(&sig2, &r, &s);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig2) == 1, "floor(n/2)+1 is high", 0);
        secp256k1_ecdsa_signature_load(ctx, &r, &s, &sig_norm);
        CHECK_T(secp256k1_scalar_eq(&s, &half_n), "neg(floor(n/2)+1) == floor(n/2)", 0);
    }

    /* Compact parse overflow / zero / exact group-order boundary edge cases (M-8/T-05). */
    memset(compact, 0xff, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0, "compact overflow fails", 0);
    {
        unsigned char n_bytes[BK_L], nm1_bytes[BK_L], one_bytes[BK_L];
        secp256k1_scalar sc_nm1;
        BK_ECDSA_SIGNATURE sig_zero;
        int idx;
        memset(&sig_zero, 0, sizeof(sig_zero));
        memset(one_bytes, 0, sizeof(one_bytes));
        one_bytes[BK_L - 1] = 1;
        secp256k1_scalar_set_int(&sc_nm1, 1);
        secp256k1_scalar_negate(&sc_nm1, &sc_nm1);
        secp256k1_scalar_get_bytes(nm1_bytes, &sc_nm1);
        memcpy(n_bytes, nm1_bytes, BK_L);
        for (idx = BK_L - 1; idx >= 0; idx--) {
            n_bytes[idx]++;
            if (n_bytes[idx] != 0) break;
        }
        /* (r = n, s = 1), (r = 1, s = n), (r = n, s = n - 1), (r = n - 1, s = n) must all fail and zero sig. */
        memcpy(compact, n_bytes, BK_L); memcpy(compact + BK_L, one_bytes, BK_L);
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0 && memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "compact r=n,s=1 fails", 0);
        memcpy(compact, one_bytes, BK_L); memcpy(compact + BK_L, n_bytes, BK_L);
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0 && memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "compact r=1,s=n fails", 0);
        memcpy(compact, n_bytes, BK_L); memcpy(compact + BK_L, nm1_bytes, BK_L);
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0 && memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "compact r=n,s=n-1 fails", 0);
        memcpy(compact, nm1_bytes, BK_L); memcpy(compact + BK_L, n_bytes, BK_L);
        memset(&sig2, 0xaa, sizeof(sig2));
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0 && memcmp(&sig2, &sig_zero, sizeof(sig2)) == 0, "compact r=n-1,s=n fails", 0);
        /* (r = n - 1, s = n - 1) is the maximum valid compact signature and must parse. */
        memcpy(compact, nm1_bytes, BK_L); memcpy(compact + BK_L, nm1_bytes, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "compact r=n-1,s=n-1 parses", 0);
    }
    memset(compact, 0, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "compact zero parses", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "compact zero fails verify", 0);

    /* DER boundary tests: small values, 0x80 sign pad, and bk511 long-form 127/128/132. */
    {
        unsigned char rbuf[BK_L], sbuf[BK_L];
        size_t want_len;
        /* Case 0: r=0, s=1 -> minimal DER (8 bytes). */
        memset(rbuf, 0, BK_L);
        memset(sbuf, 0, BK_L);
        sbuf[BK_L - 1] = 1;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der small parse", 0);
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 8, "der small len 8", (int)derlen);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der small roundtrip", 0);

        /* Case 1: r=0x80 (needs leading 0x00), s=0x7f (no leading 0x00). */
        rbuf[BK_L - 1] = 0x80;
        sbuf[BK_L - 1] = 0x7f;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 0x80 parse", 0);
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 9, "der 0x80 len 9", (int)derlen);
        CHECK_T(der[3] == 2 && der[4] == 0x00 && der[5] == 0x80, "der 0x80 pad", 0);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 0x80 roundtrip", 0);

        /* Case 2: Max-length (r, s) -> tests max DER size (102 for bk383, 135 long-form for bk511). */
        memset(rbuf, 0x55, BK_L);
        memset(sbuf, 0x66, BK_L);
        rbuf[0] = 0x7f;
        sbuf[0] = 0x3f;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der max parse", 0);
        want_len = (size_t)((4 + 2 * BK_L >= 128 ? 3 : 2) + 4 + 2 * BK_L);
        /* Undersized buffer returns 0 and sets *outputlen = want_len. */
        derlen = want_len - 1;
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 0 && derlen == want_len, "der undersized", (int)derlen);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == want_len, "der exact max", (int)derlen);
        if (4 + 2 * BK_L >= 128) {
            CHECK_T(der[0] == 0x30 && der[1] == 0x81 && der[2] == (unsigned char)(4 + 2 * BK_L), "der long-form header", 0);
        } else {
            CHECK_T(der[0] == 0x30 && der[1] == (unsigned char)(4 + 2 * BK_L), "der short-form header", 0);
        }
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der max roundtrip", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig_norm) == 1, "der max ser", 0);
        CHECK_T(memcmp(compact, compact2, sizeof(compact)) == 0, "der max eq", 0);

        /* Case 3 (bk511): exact seqlen == 127 (short-form) vs seqlen == 128 (long-form). */
#if BK_CURVE == 511
        {
            /* lenR = 64, lenS = 59 -> seqlen = 4 + 64 + 59 = 127 (short-form, total 129). */
            memset(sbuf, 0, BK_L);
            memset(sbuf + 5, 0x44, 59);
            memcpy(compact + BK_L, sbuf, BK_L);
            CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 127 parse", 0);
            derlen = sizeof(der);
            CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 129, "der seqlen 127", (int)derlen);
            CHECK_T(der[0] == 0x30 && der[1] == 127, "der 127 short header", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 127 roundtrip", 0);

            /* lenR = 64, lenS = 60 -> seqlen = 4 + 64 + 60 = 128 (long-form 0x81 0x80, total 131). */
            memset(sbuf, 0, BK_L);
            memset(sbuf + 4, 0x44, 60);
            memcpy(compact + BK_L, sbuf, BK_L);
            CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 128 parse", 0);
            derlen = sizeof(der);
            CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 131, "der seqlen 128", (int)derlen);
            CHECK_T(der[0] == 0x30 && der[1] == 0x81 && der[2] == 0x80, "der 128 long header", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 128 roundtrip", 0);
        }
#endif

        /* Comprehensive adversarial X.690 DER parser suite (matching upstream coverage). */
        {
            static const unsigned char bad_empty[1] = { 0x30 };
            static const unsigned char bad_tag[8] = { 0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_nonmin[9] = { 0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_indef[8] = { 0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_trunc_longlen[3] = { 0x30, 0x82, 0x01 };
            static const unsigned char bad_leadzero_longlen[10] = { 0x30, 0x82, 0x00, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_huge_lenleft[14] = { 0x30, 0x89, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x02, 0x01, 0x01 };
            static const unsigned char bad_longlen_oob[10] = { 0x30, 0x81, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00 };
            static const unsigned char bad_fflen[8] = { 0x30, 0xff, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_rtag[8] = { 0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_stag[8] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x03, 0x01, 0x01 };
            static const unsigned char bad_rlen_trunc[3] = { 0x30, 0x01, 0x02 };
            static const unsigned char bad_rlen_zero[7] = { 0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01 };
            static const unsigned char bad_rlen_oob[7] = { 0x30, 0x05, 0x02, 0x04, 0x01, 0x02, 0x01 };
            static const unsigned char bad_pad[9] = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_ffpad[9] = { 0x30, 0x07, 0x02, 0x02, 0xff, 0x80, 0x02, 0x01, 0x01 };
            static const unsigned char bad_trail[9] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00 };
            static const unsigned char bad_inner_trail[9] = { 0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00 };
            static const unsigned char neg_r_der[8] = { 0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01 };
            unsigned char huge_r_der[BK_L + 16];
            size_t huge_seqlen = (size_t)(BK_L + 1) + 5;
            size_t pos = 0;

            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_empty, 0) == 0, "der empty", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_empty, 1) == 0, "der trunc", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_tag, sizeof(bad_tag)) == 0, "der bad seq tag", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_nonmin, sizeof(bad_nonmin)) == 0, "der non-minimal len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_indef, sizeof(bad_indef)) == 0, "der indefinite len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_trunc_longlen, sizeof(bad_trunc_longlen)) == 0, "der trunc long len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_leadzero_longlen, sizeof(bad_leadzero_longlen)) == 0, "der leadzero long len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_huge_lenleft, sizeof(bad_huge_lenleft)) == 0, "der lenleft > sizeof(size_t)", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_longlen_oob, sizeof(bad_longlen_oob)) == 0, "der long len oob", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_fflen, sizeof(bad_fflen)) == 0, "der 0xff len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_rtag, sizeof(bad_rtag)) == 0, "der bad r tag", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_stag, sizeof(bad_stag)) == 0, "der bad s tag", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_rlen_trunc, sizeof(bad_rlen_trunc)) == 0, "der rlen trunc", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_rlen_zero, sizeof(bad_rlen_zero)) == 0, "der rlen zero", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_rlen_oob, sizeof(bad_rlen_oob)) == 0, "der rlen oob", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_pad, sizeof(bad_pad)) == 0, "der excess 0x00 pad", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_ffpad, sizeof(bad_ffpad)) == 0, "der excess 0xff pad", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_trail, sizeof(bad_trail)) == 0, "der trailing byte", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_inner_trail, sizeof(bad_inner_trail)) == 0, "der inner trailing byte", 0);

            /* Negative DER integer parses as overflow -> r = 0 (rejected by verify). */
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, neg_r_der, sizeof(neg_r_der)) == 1, "der neg r parses as overflow", 0);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "der neg r fails verify", 0);

            /* Oversized DER integer (BK_L + 1 non-zero bytes) parses as overflow -> r = 0. */
            huge_r_der[pos++] = 0x30;
            if (huge_seqlen >= 128) {
                huge_r_der[pos++] = 0x81;
            }
            huge_r_der[pos++] = (unsigned char)huge_seqlen;
            huge_r_der[pos++] = 0x02;
            huge_r_der[pos++] = (unsigned char)(BK_L + 1);
            huge_r_der[pos++] = 0x01;
            memset(huge_r_der + pos, 0x22, BK_L);
            pos += BK_L;
            huge_r_der[pos++] = 0x02;
            huge_r_der[pos++] = 0x01;
            huge_r_der[pos++] = 0x01;
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, huge_r_der, pos) == 1, "der huge r parses as overflow", 0);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "der huge r fails verify", 0);

            /* Additional Wycheproof structure-only DER adversarial cases (T-13):
             * BER constructed INTEGER (0x22), long-form integer length (0x81 0x01),
             * missing s integer, zero-length s, negative s, excess 0x00 on s,
             * and single-byte / truncated mutation sweep over a valid DER sig. */
            {
                static const unsigned char wp_ber_int_r[8]   = { 0x30, 0x06, 0x22, 0x01, 0x01, 0x02, 0x01, 0x01 };
                static const unsigned char wp_ber_int_s[8]   = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x22, 0x01, 0x01 };
                static const unsigned char wp_long_rlen[9]   = { 0x30, 0x07, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x01 };
                static const unsigned char wp_long_slen[9]   = { 0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x81, 0x01, 0x01 };
                static const unsigned char wp_missing_s[5]   = { 0x30, 0x03, 0x02, 0x01, 0x01 };
                static const unsigned char wp_zero_slen[7]   = { 0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00 };
                static const unsigned char wp_pad_s[9]       = { 0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01 };
                static const unsigned char wp_pad_zero_r[9]  = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x00, 0x02, 0x01, 0x01 };
                static const unsigned char wp_neg_s[8]       = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x80 };
                static const unsigned char wp_extra_elem[11] = { 0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
                unsigned char valid_der[2 * BK_L + 16];
                size_t valid_derlen = sizeof(valid_der);
                size_t mi;

                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_ber_int_r, sizeof(wp_ber_int_r)) == 0, "wp ber int r", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_ber_int_s, sizeof(wp_ber_int_s)) == 0, "wp ber int s", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_long_rlen, sizeof(wp_long_rlen)) == 0, "wp long rlen", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_long_slen, sizeof(wp_long_slen)) == 0, "wp long slen", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_missing_s, sizeof(wp_missing_s)) == 0, "wp missing s", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_zero_slen, sizeof(wp_zero_slen)) == 0, "wp zero slen", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_pad_s, sizeof(wp_pad_s)) == 0, "wp excess pad s", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_pad_zero_r, sizeof(wp_pad_zero_r)) == 0, "wp pad 00 00 r", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_extra_elem, sizeof(wp_extra_elem)) == 0, "wp 3rd element", 0);
                CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, wp_neg_s, sizeof(wp_neg_s)) == 1, "wp neg s parses as overflow", 0);
                CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "wp neg s fails verify", 0);

                /* Every proper prefix truncation of a valid DER sig must fail parse;
                 * every single-bit mutation across the entire DER encoding must fail verify (or fail parse). */
                CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, valid_der, &valid_derlen, &sig) == 1, "wp valid der ser", 0);
                for (mi = 0; mi < valid_derlen; mi++) {
                    unsigned char mut_der[2 * BK_L + 16];
                    unsigned int bit;
                    CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, valid_der, mi) == 0, "wp der prefix trunc fails", (int)mi);
                    for (bit = 0; bit < 8; bit++) {
                        memcpy(mut_der, valid_der, valid_derlen);
                        mut_der[mi] ^= (unsigned char)(1u << bit);
                        if (BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, mut_der, valid_derlen) == 1) {
                            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "wp der bitflip fails verify", (int)(mi * 8 + bit));
                        }
                    }
                }
            }
        }

        /* ecdsa_verify rejects u1*G + u2*P == O (P = -G, r = 1, s = 1, bits2int(msg) = 1). */
        {
            BK_PUBKEY neg_g_pk;
            secp256k1_ge neg_g_ge;
            secp256k1_scalar sc_one;
            unsigned char m2[BK_L];
            secp256k1_ge_neg(&neg_g_ge, &secp256k1_ge_const_g);
            secp256k1_pubkey_save(&neg_g_pk, &neg_g_ge);
            secp256k1_scalar_set_int(&sc_one, 1);
            secp256k1_ecdsa_signature_save(&sig2, &sc_one, &sc_one);
            memset(m2, 0, sizeof(m2));
            m2[BK_L - 1] = 2; /* bits2int(m2) == 1 */
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, m2, &neg_g_pk) == 0, "ecdsa_verify u1*G+u2*P==O fails", 0);
        }

        /* RFC 6979 with non-NULL algo16 produces a distinct valid nonce. */
        {
            static const unsigned char algo16[16] = "bkcurves-ecdsa!";
            unsigned char n1[BK_L], n2[BK_L];
            CHECK_T(BK_FN(nonce_function_rfc6979)(n1, msg, sk, NULL, NULL, 0) == 1, "rfc6979 null algo16", 0);
            CHECK_T(BK_FN(nonce_function_rfc6979)(n2, msg, sk, algo16, NULL, 0) == 1, "rfc6979 custom algo16", 0);
            CHECK_T(memcmp(n1, n2, BK_L) != 0, "rfc6979 algo16 changes nonce", 0);
        }

        /* Seeded randomized ECDSA sign / verify / compact / DER / normalize loop. */
        for (i = 0; i < test_count; i++) {
            unsigned char rsk[BK_L], rmsg[BK_L], rcomp[2 * BK_L], rcomp2[2 * BK_L];
            unsigned char rder[2 * BK_L + 16];
            size_t rderlen = sizeof(rder);
            BK_PUBKEY rpk;
            BK_ECDSA_SIGNATURE rsig, rsig2;
            test_rand_seckey(rsk);
            bk_testrand_bytes_test(rmsg, BK_L);
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &rpk, rsk) == 1, "rand ecdsa pk", i);
            CHECK_T(BK_FN(ecdsa_sign)(ctx, &rsig, rmsg, rsk, NULL, NULL) == 1, "rand ecdsa sign", i);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &rsig, rmsg, &rpk) == 1, "rand ecdsa verify", i);
            CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, rcomp, &rsig) == 1, "rand ecdsa ser comp", i);
            CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, rder, &rderlen, &rsig) == 1, "rand ecdsa ser der", i);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &rsig2, rder, rderlen) == 1, "rand ecdsa parse der", i);
            CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, rcomp2, &rsig2) == 1, "rand ecdsa reser comp", i);
            CHECK_T(memcmp(rcomp, rcomp2, sizeof(rcomp)) == 0, "rand ecdsa der roundtrip eq", i);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &rsig2, rmsg, &rpk) == 1, "rand ecdsa der verify", i);
            /* ECDSA bits2int takes the leftmost 8*BK_L - 1 bits: flipping LSB of last byte
             * leaves the digest unchanged, while flipping any of the leftmost 8*BK_L - 1 bits fails. */
            rmsg[BK_L - 1] ^= 0x01;
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &rsig2, rmsg, &rpk) == 1, "rand ecdsa flip discarded LSB still verifies", i);
            bk_testrand_flip(rmsg, BK_L - 1);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &rsig2, rmsg, &rpk) == 0, "rand ecdsa flip msg fails", i);
        }
    }

    /* Deterministic test of the xr + n == X(pr) branch in inversion-free ecdsa_verify:
     * Find a curve point R with R.x >= n (n < R.x < p), set sigr = R.x - n, sigs = 1,
     * msg = 1, and P = sigr^{-1} * (R - G), so u1*G + u2*P = G + sigr*P = R. */
    {
        secp256k1_fe x = secp256k1_ecdsa_const_order_as_fe;
        secp256k1_ge R, P;
        secp256k1_gej Rj, Pj, negG;
        secp256k1_scalar sigr, sigs, rinv, m;
        unsigned char xbytes[BK_L], mbytes[BK_L];
        int over = 0, tries = 0;

        secp256k1_fe_add_int(&x, 1);
        secp256k1_fe_normalize_var(&x);
        while (!secp256k1_ge_set_xo_var(&R, &x, 0)) {
            secp256k1_fe_add_int(&x, 1);
            secp256k1_fe_normalize_var(&x);
            tries++;
            CHECK_T(tries < 100, "find point with x > n", tries);
        }
        secp256k1_fe_get_bytes(xbytes, &R.x);
        secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
        CHECK_T(over == 1 && !secp256k1_scalar_is_zero(&sigr), "R.x overflows n", 0);

        /* Note: ecdsa_verify applies bits2int (>> 1) to mbytes, so set mbytes = 2
         * so that bits2int(mbytes) == 1. */
        secp256k1_scalar_set_int(&sigs, 1);
        secp256k1_scalar_set_int(&m, 2);
        secp256k1_scalar_get_bytes(mbytes, &m);

        secp256k1_ge_neg(&P, &secp256k1_ge_const_g);
        secp256k1_gej_set_ge(&negG, &P);
        secp256k1_gej_add_ge_var(&Rj, &negG, &R, NULL); /* R - G */
        secp256k1_scalar_inverse_var(&rinv, &sigr);
        secp256k1_ecmult(&Pj, &Rj, &rinv, NULL); /* r^{-1} * (R - G) */
        secp256k1_ge_set_gej_var(&P, &Pj);
        secp256k1_pubkey_save(&pk, &P);
        secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);

        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 1, "ecdsa_verify xr+n==X(R) branch", 0);
        mbytes[BK_L - 1] ^= 4;
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify xr+n wrong msg", 0);

        /* Test the xr >= p - n guard in inversion-free ecdsa_verify:
         * (1) Valid signature with R.x >= p - n (r + n >= p) must still accept via xr == X(R).
         * (2) Forgery attempt with R = -G (X(R) = G.x), sigr = (p - n) + G.x (< n, >= p - n),
         *     sigs = 1, bits2int(m) = 1, P = sigr^{-1}*(R - G): u1*G + u2*P = R has
         *     X(R) = G.x == (sigr + n) mod p, so without the xr >= p - n guard it would
         *     falsely verify; with the guard it must reject. */
        {
            secp256k1_fe xhi = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe xwrap;
            secp256k1_ge Rhi, Ptest, RnegG;
            int tries2 = 0;

            while (!secp256k1_ge_set_xo_var(&Rhi, &xhi, 0)) {
                secp256k1_fe_add_int(&xhi, 1);
                secp256k1_fe_normalize_var(&xhi);
                tries2++;
                CHECK_T(tries2 < 100, "find point with x >= p - n", tries2);
            }
            secp256k1_fe_get_bytes(xbytes, &Rhi.x);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0 && !secp256k1_scalar_is_zero(&sigr), "Rhi.x in [p-n, n)", 0);
            secp256k1_scalar_set_int(&m, 2);
            secp256k1_scalar_get_bytes(mbytes, &m);
            secp256k1_gej_add_ge_var(&Rj, &negG, &Rhi, NULL);
            secp256k1_scalar_inverse_var(&rinv, &sigr);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL);
            secp256k1_ge_set_gej_var(&Ptest, &Pj);
            secp256k1_pubkey_save(&pk, &Ptest);
            secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 1, "ecdsa_verify valid r >= p-n accepts", 0);
            mbytes[BK_L - 1] ^= 4;
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify valid r >= p-n wrong msg rejects", 0);

            /* (2) Wrap-mod-p forgery guard test: sigr = (p - n) + G.x, R = -G. */
            secp256k1_ge_neg(&RnegG, &secp256k1_ge_const_g);
            xwrap = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe_add(&xwrap, &RnegG.x);
            secp256k1_fe_normalize_var(&xwrap);
            secp256k1_fe_get_bytes(xbytes, &xwrap);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0 && !secp256k1_scalar_is_zero(&sigr), "(p-n)+G.x < n", 0);
            secp256k1_scalar_set_int(&m, 2);
            secp256k1_scalar_get_bytes(mbytes, &m);
            secp256k1_gej_add_ge_var(&Rj, &negG, &RnegG, NULL); /* -2*G */
            secp256k1_scalar_inverse_var(&rinv, &sigr);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL); /* sigr^{-1} * (-G - G) */
            secp256k1_ge_set_gej_var(&Ptest, &Pj);
            secp256k1_pubkey_save(&pk, &Ptest);
            secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify wrap-mod-p forgery rejected", 0);
        }
    }

    /* Zeroed pubkey passed to ecdsa_verify triggers illegal_callback and returns 0. */
    {
        BK_PUBKEY pk_zero;
        int ecount = 0;
        memset(&pk_zero, 0, sizeof(pk_zero));
        BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk_zero) == 0 && ecount == 1, "ecdsa_verify zero pk illegal", 0);
        BK_FN(context_set_illegal_callback)(ctx, NULL, NULL);
    }

    /* Independent Python-generated Known-Answer Tests from bk/tools/gen_moduledata.py
     * (SEC1 bits2int + RFC 6979 HMAC-SHA256 attempts 0/1/2 + low-S ECDSA). */
    {
        unsigned char pk_out[BK_L], nonce_out[BK_L];
        size_t pk_len = sizeof(pk_out);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, td_ecdsa_sk) == 1, "kat pubkey_create", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, pk_out, &pk_len, &pk, BK_EC_COMPRESSED) == 1 && pk_len == BK_L, "kat pubkey ser", 0);
        CHECK_T(memcmp(pk_out, td_ecdsa_pk_comp, BK_L) == 0, "kat pubkey exact", 0);
        CHECK_T(BK_FN(nonce_function_rfc6979)(nonce_out, td_ecdsa_msg, td_ecdsa_sk, NULL, NULL, 0) == 1, "kat rfc6979 nonce 0", 0);
        CHECK_T(memcmp(nonce_out, td_ecdsa_nonce0, BK_L) == 0, "kat rfc6979 nonce0 exact", 0);
        CHECK_T(BK_FN(nonce_function_rfc6979)(nonce_out, td_ecdsa_msg, td_ecdsa_sk, NULL, NULL, 1) == 1, "kat rfc6979 nonce 1", 0);
        CHECK_T(memcmp(nonce_out, td_ecdsa_nonce1, BK_L) == 0, "kat rfc6979 nonce1 exact", 0);
        CHECK_T(BK_FN(nonce_function_rfc6979)(nonce_out, td_ecdsa_msg, td_ecdsa_sk, NULL, NULL, 2) == 1, "kat rfc6979 nonce 2", 0);
        CHECK_T(memcmp(nonce_out, td_ecdsa_nonce2, BK_L) == 0, "kat rfc6979 nonce2 exact", 0);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, td_ecdsa_msg, td_ecdsa_sk, NULL, NULL) == 1, "kat ecdsa_sign 0", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "kat ser 0", 0);
        CHECK_T(memcmp(compact, td_ecdsa_sig0, 2 * BK_L) == 0, "kat ecdsa_sig0 exact", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, td_ecdsa_msg, &pk) == 1, "kat verify 0", 0);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, td_ecdsa_msg, td_ecdsa_sk, NULL, td_ecdsa_extra) == 1, "kat ecdsa_sign 1", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig2) == 1, "kat ser 1", 0);
        CHECK_T(memcmp(compact2, td_ecdsa_sig1, 2 * BK_L) == 0, "kat ecdsa_sig1 exact", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, td_ecdsa_msg, &pk) == 1, "kat verify 1", 0);
    }

    BK_FN(context_destroy)(ctx);
}

#ifdef ENABLE_MODULE_EXTRAKEYS
static void test_extrakeys_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk[BK_L], sk_out[BK_L], sk_tw[BK_L], tweak[BK_L], zero[BK_L], order[BK_L];
    BK_KEYPAIR kp, kp_zero;
    BK_PUBKEY pk, pk_expected;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);

    memset(zero, 0, sizeof(zero));
    memset(&kp_zero, 0, sizeof(kp_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }
    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 31 + 5);
        tweak[i] = (unsigned char)(i * 13 + 7);
    }
    sk[0] &= 0x3f;
    tweak[0] &= 0x3f;

    /* Invalid secret keys fail and zero entire keypair. */
    memset(&kp, 0xaa, sizeof(kp));
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, zero) == 0, "keypair_create zero fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_create zero clears", 0);
    memset(&kp, 0xaa, sizeof(kp));
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, order) == 0, "keypair_create n fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_create n clears", 0);

    /* Static context rejected via illegal_callback. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_create)(&static_copy, &kp, sk) == 0 && ecount == 1, "keypair_create static illegal", 0);

    /* Valid create + sec + pub. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "keypair_create valid", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1, "keypair_sec", 0);
    CHECK_T(memcmp(sk_out, sk, BK_L) == 0, "keypair_sec eq", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "keypair_pub", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_expected, sk) == 1, "ec_pubkey_create", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_expected) == 0, "keypair_pub eq", 0);

    /* keypair_tweak_add matches ec_seckey_tweak_add and ec_pubkey_tweak_add. */
    memcpy(sk_tw, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk_tw, tweak) == 1, "ref seckey tweak", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk_expected, tweak) == 1, "ref pubkey tweak", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 1, "keypair_tweak_add", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1 && memcmp(sk_out, sk_tw, BK_L) == 0, "tweaked kp sec eq", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_expected) == 0, "tweaked kp pub eq", 0);

    /* Tweak by zero is identity. */
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, zero) == 1, "keypair_tweak_add 0", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1 && memcmp(sk_out, sk_tw, BK_L) == 0, "tweaked 0 sec eq", 0);

    /* Tweak by -sk_tw fails and zeroes keypair. */
    memcpy(tweak, sk_tw, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, tweak) == 1, "negate sk_tw", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 0, "keypair_tweak_add -sk fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_tweak_add -sk clears", 0);

    /* Tweak by n fails and zeroes keypair. */
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "keypair recreate", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, order) == 0, "keypair_tweak_add n fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_tweak_add n clears", 0);

    /* Tweak on zeroed keypair triggers illegal_callback. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp_zero, zero) == 0 && ecount == 1, "tweak zero kp illegal", 0);
    CHECK_T(BK_FN(keypair_create)(ctx, NULL, sk) == 0 && ecount == 2, "null kp_create kp", 0);
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, NULL) == 0 && ecount == 3, "null kp_create sk", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, NULL, &kp) == 0 && ecount == 4, "null kp_sec out", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, NULL) == 0 && ecount == 5, "null kp_sec kp", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, NULL, &kp) == 0 && ecount == 6, "null kp_pub out", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, NULL) == 0 && ecount == 7, "null kp_pub kp", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, NULL, zero) == 0 && ecount == 8, "null kp_tweak kp", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, NULL) == 0 && ecount == 9, "null kp_tweak tw", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
static int test_schnorr_nonce_fail(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)nonce; (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    return 0;
}

static int test_schnorr_nonce_zero(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0, BK_L);
    return 1;
}

static int test_schnorr_nonce_fixed(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    const unsigned char *val = (const unsigned char *)data;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen;
    memcpy(nonce, val, BK_L);
    return 1;
}

static int test_schnorr_nonce_overflow(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0xff, BK_L);
    return 1;
}

static int test_schnorr_nonce_32only(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    /* Simulates a buggy 32-byte BIP340-style callback leaving [32, BK_L) untouched. */
    for (i = 0; i < 32; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    return 1;
}

static int test_schnorr_nonce_32tail(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    /* Simulates a buggy trailing 32-byte callback leaving [0, BK_L - 32) untouched. */
    for (i = BK_L - 32; i < BK_L; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    return 1;
}

/* Distinct function pointer forwarding to the public bk*_nonce_function_bkschnorr
 * so sign_internal exercises the external noncefp path rather than its fast check. */
static int test_schnorr_nonce_forward(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    return BK_FN(nonce_function_bkschnorr)(nonce, msg, msglen, key, pk, algo, algolen, data);
}

static void test_schnorrsig_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sig[2 * BK_L], sig2[2 * BK_L], zero_sig[2 * BK_L];
    unsigned char pk_ser[BK_L], fixed_k[BK_L], seed[32];
    BK_KEYPAIR kp, kp_zero;
    BK_PUBKEY pk, pk_zero;
    BK_SCHNORRSIG_EXTRAPARAMS ep = { BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT, NULL, NULL };
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    memset(zero_sig, 0, sizeof(zero_sig));
    memset(&kp_zero, 0, sizeof(kp_zero));
    memset(&pk_zero, 0, sizeof(pk_zero));

    /* Vector assumptions used by targeted checks below. */
    {
        unsigned char zero32[32] = { 0 };
        CHECK_T(TD_SIGN_COUNT >= 2, "td_sign has >= 2 vectors", 0);
        CHECK_T(memcmp(td_sign[0].aux, zero32, 32) == 0, "td_sign[0] has all-zero aux", 0);
        CHECK_T(td_sign[1].msglen == 32, "td_sign[1] has 32-byte msg", 0);
    }

    /* Official bip-bk-schnorr signing vectors from bk/vectors/test-vectors.csv:
     * byte-for-byte match for pubkey, sign32, sign_custom (including empty/1B/100B
     * messages and NULL aux_rand == all-zero aux_rand). */
    for (i = 0; i < TD_SIGN_COUNT; i++) {
        const unsigned char *m = td_sign[i].msglen ? (td_sign_msgs + td_sign[i].msgoff) : NULL;
        size_t pk_len = sizeof(pk_ser);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[i].sk) == 1, "bip sign kp_create", i);
        CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "bip sign kp_pub", i);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, pk_ser, &pk_len, &pk, BK_EC_COMPRESSED) == 1 && pk_len == BK_L, "bip sign pk ser", i);
        CHECK_T(memcmp(pk_ser, td_sign[i].pk, BK_L) == 0, "bip sign pk exact", i);

        ep.noncefp = NULL;
        ep.ndata = (void *)td_sign[i].aux;
        CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, m, td_sign[i].msglen, &kp, &ep) == 1, "bip sign_custom", i);
        CHECK_T(memcmp(sig, td_sign[i].sig, 2 * BK_L) == 0, "bip sign_custom exact", i);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, m, td_sign[i].msglen, &pk) == 1, "bip sign verify", i);

        if (td_sign[i].msglen == 32) {
            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, m, &kp, td_sign[i].aux) == 1, "bip sign32", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign32 exact", i);
        }
        /* Vector 0 has all-zero aux_rand: NULL aux_rand / NULL extraparams must match identically. */
        if (i == 0) {
            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, m, &kp, NULL) == 1, "bip sign32 NULL aux", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign32 NULL aux exact", i);
            CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig2, m, td_sign[i].msglen, &kp, NULL) == 1, "bip sign_custom NULL ep", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign_custom NULL ep exact", i);
        }
    }

    /* Sign with a tweaked keypair (covering odd/even y) and verify with tweaked pubkey. */
    {
        unsigned char tweak[BK_L];
        unsigned char msg32[32];
        for (i = 0; i < BK_L; i++) tweak[i] = (unsigned char)(i * 7 + 3);
        tweak[0] &= 0x3f;
        for (i = 0; i < 32; i++) msg32[i] = (unsigned char)(i + 9);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[1].sk) == 1, "tweak sign kp", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "tweak sign pk", 0);
        CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 1, "tweak sign kp_tweak", 0);
        CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk, tweak) == 1, "tweak sign pk_tweak", 0);
        CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, msg32, &kp, NULL) == 1, "tweak sign32", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &pk) == 1, "tweak verify", 0);
        /* Context randomization preserves deterministic signature. */
        for (i = 0; i < 32; i++) seed[i] = (unsigned char)(i * 17 + 1);
        CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "schnorr randomize", 0);
        CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, msg32, &kp, NULL) == 1, "schnorr sign post-rand", 0);
        CHECK_T(memcmp(sig, sig2, 2 * BK_L) == 0, "schnorr sign deterministic post-rand", 0);
    }

    /* Custom noncefp: fail, zero nonce, exact-n nonce (0 mod n), overflowing 0xff..ff
     * nonce (full multi-subtraction reduction), fixed nonce, and forwarding wrapper. */
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[1].sk) == 1, "custom nonce kp", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "custom nonce pk", 0);
    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_fail;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp fail", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp fail clears sig", 0);

    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_zero;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp zero", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp zero clears sig", 0);

    /* Exact n: reduces to 0 mod n -> sign must fail and zero sig. */
    {
        unsigned char order[BK_L];
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
        memset(sig, 0xaa, sizeof(sig));
        ep.noncefp = test_schnorr_nonce_fixed;
        ep.ndata = order;
        CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp exact n fails", 0);
        CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp exact n clears sig", 0);
    }

    /* Overflowing 0xff..ff nonce (8*L-bit input >= 2*n): reduces mod n to valid k != 0. */
    ep.noncefp = test_schnorr_nonce_overflow;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp overflow ok", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "noncefp overflow verify", 0);

    /* Public bk*_nonce_function_bkschnorr forwarded via distinct pointer matches internal path. */
    ep.noncefp = test_schnorr_nonce_forward;
    ep.ndata = (void *)td_sign[1].aux;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp forward ok", 0);
    CHECK_T(memcmp(sig, td_sign[1].sig, 2 * BK_L) == 0, "noncefp forward exact", 0);

    /* Full-width fixed nonce succeeds and verifies. */
    memset(fixed_k, 0, sizeof(fixed_k));
    fixed_k[0] = 0x12;
    fixed_k[BK_L - 1] = 19;
    ep.noncefp = test_schnorr_nonce_fixed;
    ep.ndata = fixed_k;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp fixed full-width", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "noncefp fixed full-width verify", 0);

    /* Custom noncefp hardening: reject 32-byte-only callback (sentinel untouched)
     * and callbacks leaving either 32-byte half ([0, 32) or [BK_L - 32, BK_L)) all zero. */
    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_32only;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp 32-byte-only fails", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp 32-byte-only clears sig", 0);

    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_32tail;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp 32-byte-tail fails", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp 32-byte-tail clears sig", 0);

    memset(fixed_k, 0, sizeof(fixed_k));
    fixed_k[BK_L - 1] = 19; /* [0, 32) all zero */
    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_fixed;
    ep.ndata = fixed_k;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp hi-32-zero fails", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp hi-32-zero clears sig", 0);

    memset(fixed_k, 0, sizeof(fixed_k));
    fixed_k[0] = 0x12; /* [BK_L - 32, BK_L) all zero */
    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_fixed;
    ep.ndata = fixed_k;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp lo-32-zero fails", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp lo-32-zero clears sig", 0);

    /* Direct unit tests for the cold bk_schnorr_verify_2d fallback (valid, invalid,
     * e == 0, and s*G - e*P == O infinity rejection). */
    {
        secp256k1_ge rge, pkge;
        secp256k1_scalar s_sc, e_sc, s_bad;
        const unsigned char *m1 = td_sign_msgs + td_sign[1].msgoff;
        CHECK_T(secp256k1_eckey_pubkey_parse(&rge, td_sign[1].sig, BK_L) == 1, "verify_2d parse R", 0);
        CHECK_T(secp256k1_pubkey_load(ctx, &pkge, &pk) == 1, "verify_2d load pk", 0);
        secp256k1_scalar_set_bytes(&s_sc, td_sign[1].sig + BK_L, NULL);
        bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e_sc, td_sign[1].sig, td_sign[1].pk, m1, 32);
        CHECK_T(bk_schnorr_verify_2d(&rge, &pkge, &e_sc, &s_sc) == 1, "verify_2d valid sig", 0);
        secp256k1_scalar_add(&s_bad, &s_sc, &secp256k1_scalar_one);
        CHECK_T(bk_schnorr_verify_2d(&rge, &pkge, &e_sc, &s_bad) == 0, "verify_2d bad s", 0);
        /* e == 0: R == s*G succeeds when s == 1, R == G; fails when R != G. */
        secp256k1_scalar_set_int(&e_sc, 0);
        secp256k1_scalar_set_int(&s_sc, 1);
        CHECK_T(bk_schnorr_verify_2d(&secp256k1_ge_const_g, &pkge, &e_sc, &s_sc) == 1, "verify_2d e==0 valid", 0);
        CHECK_T(bk_schnorr_verify_2d(&rge, &pkge, &e_sc, &s_sc) == 0, "verify_2d e==0 invalid", 0);
        /* s*G - e*P == O (P = G, e = 1, s = 1) must return 0. */
        secp256k1_scalar_set_int(&e_sc, 1);
        CHECK_T(bk_schnorr_verify_2d(&secp256k1_ge_const_g, &secp256k1_ge_const_g, &e_sc, &s_sc) == 0, "verify_2d inf fails", 0);
    }

    /* Seeded randomized Schnorr sign/verify/tamper loop with variable message lengths (0..160 bytes). */
    for (i = 0; i < test_count; i++) {
        unsigned char rsk[BK_L], raux[32], rmsg[160], rsig[2 * BK_L];
        size_t mlen = (size_t)bk_testrand_int(sizeof(rmsg) + 1);
        BK_KEYPAIR rkp;
        BK_PUBKEY rpk;
        BK_SCHNORRSIG_EXTRAPARAMS rep = { BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT, NULL, NULL };
        test_rand_seckey(rsk);
        bk_testrand_bytes_test(raux, 32);
        if (mlen > 0) bk_testrand_bytes_test(rmsg, mlen);
        rep.ndata = (i & 1) ? (void *)raux : NULL;
        CHECK_T(BK_FN(keypair_create)(ctx, &rkp, rsk) == 1, "rand schnorr kp", i);
        CHECK_T(BK_FN(keypair_pub)(ctx, &rpk, &rkp) == 1, "rand schnorr pk", i);
        CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, rsig, mlen ? rmsg : NULL, mlen, &rkp, &rep) == 1, "rand schnorr sign", i);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, rsig, mlen ? rmsg : NULL, mlen, &rpk) == 1, "rand schnorr verify", i);
        bk_testrand_flip(rsig, 2 * BK_L);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, rsig, mlen ? rmsg : NULL, mlen, &rpk) == 0, "rand schnorr flip sig fails", i);
    }

    /* Verify rejects s == 0xff..ff (td_bip row 13 already covers s == n). */
    memcpy(sig2, td_sign[1].sig, 2 * BK_L);
    memset(sig2 + BK_L, 0xff, BK_L);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 0, "verify rejects s=0xff..ff", 0);

    /* Direct nonce_function_bkschnorr argument, long-algo, & bit-flip checks. */
    {
        unsigned char nbase[BK_L], nout[BK_L];
        unsigned char m[32], k[BK_L], p[BK_L], a[32], algo_buf[16], long_algo[300];
        static const unsigned char algo[] = BK_NAME "/nonce";
        size_t alen = sizeof(algo) - 1;

        memset(long_algo, 'A', sizeof(long_algo));
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, NULL, alen, NULL) == 0, "noncefn null algo", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, 0, NULL) == 0, "noncefn empty algo", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, long_algo, sizeof(long_algo), NULL) == 1, "noncefn long algo ok", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 1, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 0, "noncefn null msg nonzero", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(NULL, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 0, "noncefn null out", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 1, "noncefn valid empty", 0);

        memcpy(m, td_sign_msgs + td_sign[1].msgoff, 32);
        memcpy(k, td_sign[1].sk, BK_L);
        memcpy(p, td_sign[1].pk, BK_L);
        memcpy(a, td_sign[1].aux, 32);
        memcpy(algo_buf, algo, alen);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nbase, m, 32, k, p, algo_buf, alen, a) == 1, "noncefn base", 0);

        m[15] ^= 0x04;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip msg", 0);
        m[15] ^= 0x04;

        k[BK_L - 1] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip key", 0);
        k[BK_L - 1] ^= 0x01;

        p[0] ^= 0x80;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip pk", 0);
        p[0] ^= 0x80;

        algo_buf[alen - 1] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip algo", 0);
        algo_buf[alen - 1] ^= 0x01;

        a[0] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip aux", 0);
    }

    /* Deterministic pseudo-random loop: sign, verify, tamper R/s/msg/pk, and assert
     * both even and odd y parities are exercised for both pubkey and R. */
    {
        int seen_pk_parity = 0, seen_r_parity = 0;
        unsigned char rsk[BK_L], rmsg[32], raux[32], rpk_ser[BK_L];
        BK_KEYPAIR rkp;
        BK_PUBKEY rpk, rpk_bad;
        for (i = 0; i < 16; i++) {
            size_t j, rpk_len = sizeof(rpk_ser);
            for (j = 0; j < BK_L; j++) rsk[j] = (unsigned char)((i + 1) * 43 + j * 19);
            rsk[0] &= 0x3f;
            for (j = 0; j < 32; j++) {
                rmsg[j] = (unsigned char)((i + 3) * 29 + j * 7);
                raux[j] = (unsigned char)((i + 5) * 17 + j * 13);
            }
            CHECK_T(BK_FN(keypair_create)(ctx, &rkp, rsk) == 1, "rand loop kp", i);
            CHECK_T(BK_FN(keypair_pub)(ctx, &rpk, &rkp) == 1, "rand loop pk", i);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, rpk_ser, &rpk_len, &rpk, BK_EC_COMPRESSED) == 1, "rand loop ser", i);
            seen_pk_parity |= (rpk_ser[0] & 0x80) ? 2 : 1;

            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, rmsg, &rkp, raux) == 1, "rand loop sign", i);
            seen_r_parity |= (sig[0] & 0x80) ? 2 : 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk) == 1, "rand loop verify", i);

            /* Tamper R parity bit -> must fail. */
            memcpy(sig2, sig, 2 * BK_L);
            sig2[0] ^= 0x80;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, rmsg, 32, &rpk) == 0, "rand loop bad R parity", i);

            /* Tamper s -> must fail. */
            memcpy(sig2, sig, 2 * BK_L);
            sig2[2 * BK_L - 1] ^= 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, rmsg, 32, &rpk) == 0, "rand loop bad s", i);

            /* Tamper msg -> must fail. */
            rmsg[i % 32] ^= 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk) == 0, "rand loop bad msg", i);
            rmsg[i % 32] ^= 1;

            /* Tamper pubkey (negate -> flipped y parity) -> must fail. */
            rpk_bad = rpk;
            CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &rpk_bad) == 1, "rand loop neg pk", i);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk_bad) == 0, "rand loop bad pk", i);
        }
        CHECK_T(seen_pk_parity == 3, "rand loop hit both pk y parities", seen_pk_parity);
        CHECK_T(seen_r_parity == 3, "rand loop hit both R y parities", seen_r_parity);
    }

    /* Custom SHA256 compression callback is honored in both sign and verify. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    test_sha256_count = 0;
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, &kp, td_sign[1].aux) == 1, "custom sha256 sign32", 0);
    CHECK_T(test_sha256_count > 0 && memcmp(sig, td_sign[1].sig, 2 * BK_L) == 0, "custom sha256 sign32 used & exact", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "custom sha256 verify", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 verify used", 0);
    BK_FN(context_set_sha256_compression)(ctx, NULL);

    /* Regression test for schoolbook fe_sqr top-limb carry > TOPM + 256 (M-2/F1):
     * valid curve points whose Y^4 triggers a high top-limb carry in gej_double
     * and bk_ecmult_eis8_raw must not abort -DVERIFY builds. */
    {
#if BK_CURVE == 383
        static const unsigned char crafted_uncomp[1 + 2 * BK_L] = {
            0x04, 0x40, 0x74, 0x70, 0xfd, 0x9d, 0xe7, 0xe3, 0xd2, 0xfe, 0x6c, 0xdd,
            0x2c, 0x1e, 0x40, 0x97, 0x27, 0x52, 0x0b, 0x91, 0x3a, 0x4b, 0x20, 0x64,
            0x01, 0x91, 0xfc, 0x0d, 0x8a, 0x4a, 0x07, 0xae, 0x33, 0xbe, 0xe9, 0xfe,
            0xcf, 0x13, 0xbd, 0x68, 0x2f, 0x14, 0x2d, 0xb7, 0x7f, 0xa2, 0x11, 0xa9,
            0x53, 0x47, 0xa3, 0x73, 0x7e, 0xe1, 0x3d, 0x43, 0x4e, 0x1f, 0x57, 0xe5,
            0xaf, 0x35, 0x53, 0x12, 0x51, 0x14, 0xbc, 0xa0, 0x0d, 0xc8, 0x6b, 0x98,
            0xc0, 0xf0, 0x46, 0xb5, 0x1a, 0x3d, 0x46, 0x20, 0x83, 0x4e, 0x6e, 0x0c,
            0x8a, 0x52, 0x2f, 0x5f, 0xe9, 0x86, 0xab, 0xf9, 0x45, 0x9e, 0xc1, 0x9c,
            0xf1
        };
#else
        static const unsigned char crafted_uncomp[1 + 2 * BK_L] = {
            0x04, 0x20, 0xf4, 0xb5, 0xa9, 0xb2, 0x0f, 0xc4, 0xfd, 0xb0, 0xca, 0x17,
            0x87, 0xde, 0xbc, 0xad, 0x12, 0x2d, 0xd6, 0x91, 0x7c, 0xc7, 0xbf, 0xb8,
            0xd6, 0xba, 0xb9, 0x2a, 0x86, 0x50, 0xc5, 0xb0, 0x1d, 0x9f, 0xca, 0x73,
            0x3c, 0xe9, 0xc6, 0x86, 0xb3, 0xf9, 0x73, 0xea, 0xed, 0xf8, 0xe9, 0x09,
            0xe2, 0xe2, 0xd6, 0x43, 0x39, 0x3a, 0xad, 0x52, 0x54, 0xba, 0x9b, 0x55,
            0xde, 0xcc, 0xd3, 0x66, 0x9d, 0x58, 0x5f, 0xbb, 0x23, 0x43, 0x23, 0xfa,
            0x64, 0xd5, 0xb9, 0x08, 0x47, 0x42, 0x0b, 0x39, 0x59, 0x29, 0xd1, 0xfa,
            0x2a, 0x71, 0x47, 0x53, 0x52, 0xd6, 0x9a, 0x24, 0xc0, 0x59, 0x0e, 0x13,
            0x2f, 0xdb, 0x71, 0xbe, 0x02, 0x6a, 0x1b, 0xe2, 0xaa, 0x4c, 0xe4, 0x25,
            0x6f, 0x59, 0x43, 0xe2, 0xc6, 0xd9, 0x81, 0x05, 0x6c, 0x34, 0xf0, 0x39,
            0x25, 0x29, 0xce, 0x6d, 0x53, 0xfa, 0xda, 0xaa, 0xe1
        };
#endif
        BK_PUBKEY cpk;
        secp256k1_ge cge;
        secp256k1_gej cgej, cdbl;
        unsigned char csig[2 * BK_L], cmsg[32];
        size_t clen = BK_L;

        CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &cpk, crafted_uncomp, sizeof(crafted_uncomp)) == 1, "crafted pt parse", 0);
        CHECK_T(secp256k1_pubkey_load(ctx, &cge, &cpk) == 1, "crafted pt load", 0);
        secp256k1_gej_set_ge(&cgej, &cge);
        secp256k1_gej_double(&cdbl, &cgej);
        CHECK_T(!secp256k1_gej_is_infinity(&cdbl), "crafted pt gej_double", 0);
        memset(csig, 0, sizeof(csig));
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, csig, &clen, &cpk, BK_EC_COMPRESSED) == 1 && clen == BK_L, "crafted pt ser", 0);
        csig[2 * BK_L - 1] = 1;
        memset(cmsg, 0x42, sizeof(cmsg));
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, csig, cmsg, sizeof(cmsg), &cpk) == 0, "crafted pt schnorr verify no VERIFY abort", 0);
    }

    /* Direct check of bk_schnorr_verify_2d cold fallback (including e == 0 edge case)
     * using freshly parsed compressed R values WITHOUT normalizing r_ge.y afterward,
     * explicitly covering both principal-root and negated-root y parities. */
    {
        secp256k1_ge pk_ge, r_gen, r_parsed, r_flipped;
        secp256k1_scalar zero_e, s_val;
        unsigned char r_enc[BK_L], r_flip_enc[BK_L];
        int hit_principal = 0, hit_negated = 0;
        int trial;

        secp256k1_pubkey_load(ctx, &pk_ge, &pk);
        secp256k1_scalar_set_int(&zero_e, 0);
        for (trial = 1; trial <= 16; trial++) {
            secp256k1_fe x2, x3, root;
            int odd;
            secp256k1_scalar_set_int(&s_val, (unsigned int)trial);
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r_gen, &s_val);
            secp256k1_eckey_pubkey_serialize_compressed(&r_gen, r_enc);
            odd = (r_enc[0] >> 7) & 1;

            /* Determine whether ge_set_xo_var takes the bk_fe_neg_m1_tight branch. */
            secp256k1_fe_sqr(&x2, &r_gen.x);
            secp256k1_fe_mul(&x3, &x2, &r_gen.x);
            secp256k1_fe_add_int(&x3, SECP256K1_B);
            CHECK_T(secp256k1_fe_sqrt(&root, &x3) == 1, "verify_2d sqrt", trial);
            secp256k1_fe_normalize_var(&root);
            if (secp256k1_fe_is_odd(&root) == odd) {
                hit_principal++;
            } else {
                hit_negated++;
            }

            CHECK_T(secp256k1_eckey_pubkey_parse(&r_parsed, r_enc, BK_L) == 1, "verify_2d parse R", trial);
            CHECK_T(bk_schnorr_verify_2d(&r_parsed, &pk_ge, &zero_e, &s_val) == 1, "verify_2d e==0 parsed ok", trial);

            memcpy(r_flip_enc, r_enc, BK_L);
            r_flip_enc[0] ^= 0x80;
            CHECK_T(secp256k1_eckey_pubkey_parse(&r_flipped, r_flip_enc, BK_L) == 1, "verify_2d parse flipped R", trial);
            CHECK_T(bk_schnorr_verify_2d(&r_flipped, &pk_ge, &zero_e, &s_val) == 0, "verify_2d e==0 flipped y fails", trial);
        }
        CHECK_T(hit_principal > 0 && hit_negated > 0, "verify_2d hit both root parities", 0);

        /* Exercise the 2D fallback through the PUBLIC schnorrsig_verify API (M-4/T-01)
         * by forcing challenge e == 0 via a zero-output SHA-256 compression mock:
         * sig = (R, s) with R = s*G must verify, while bad s and flipped R y-parity reject. */
        {
            BK_CONTEXT *ctx_z = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
            unsigned char zsig[2 * BK_L], zmsg[1];
            ctx_z->hash_ctx.fn_sha256_compression = test_sha256_zero_compression;
            zmsg[0] = 0x42;
            secp256k1_scalar_set_int(&s_val, 7);
            secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r_gen, &s_val);
            secp256k1_eckey_pubkey_serialize_compressed(&r_gen, zsig);
            secp256k1_scalar_get_bytes(zsig + BK_L, &s_val);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx_z, zsig, zmsg, sizeof(zmsg), &pk) == 1, "public verify 2D fallback e==0 ok", 0);
            zsig[2 * BK_L - 1] ^= 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx_z, zsig, zmsg, sizeof(zmsg), &pk) == 0, "public verify 2D fallback bad s", 0);
            zsig[2 * BK_L - 1] ^= 1;
            zsig[0] ^= 0x80;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx_z, zsig, zmsg, sizeof(zmsg), &pk) == 0, "public verify 2D fallback flipped R", 0);
            BK_FN(context_destroy)(ctx_z);
        }
    }

    /* Illegal-argument callback coverage for sign32, sign_custom, verify. */
    ecount = 0;
    CHECK_T(BK_FN(schnorrsig_sign32)(&static_copy, sig, td_sign_msgs, &kp, NULL) == 0 && ecount == 1, "sign32 static illegal", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, NULL, td_sign_msgs, &kp, NULL) == 0 && ecount == 2, "sign32 null sig", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, NULL, &kp, NULL) == 0 && ecount == 3, "sign32 null msg32", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs, NULL, NULL) == 0 && ecount == 4, "sign32 null kp", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs, &kp_zero, NULL) == 0 && ecount == 5, "sign32 zero kp", 0);
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, NULL, 1, &kp, NULL) == 0 && ecount == 6, "sign_custom null msg len 1", 0);
    ep.magic[0] ^= 1;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, NULL, 0, &kp, &ep) == 0 && ecount == 7, "sign_custom bad magic", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, NULL, NULL, 0, &pk) == 0 && ecount == 8, "verify null sig", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 1, &pk) == 0 && ecount == 9, "verify null msg len 1", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 0, NULL) == 0 && ecount == 10, "verify null pk", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 0, &pk_zero) == 0 && ecount == 11, "verify zero pk", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_ECDH
static int test_ecdh_hash_fail(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    (void)out; (void)x; (void)y; (void)data;
    return 0;
}

static int test_ecdh_hash_raw(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    int *calls = (int *)data;
    (*calls)++;
    memcpy(out, x, BK_L);
    memcpy(out + BK_L, y, BK_L);
    return 1;
}

static int test_ecdh_hash_forward(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    return BK_FN(ecdh_hash_function_sha256)(out, x, y, data);
}

static void test_ecdh_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    int ecount = 0;
    unsigned char ska[BK_L], skb[BK_L], zero[BK_L], order[BK_L], over_sk[BK_L];
    unsigned char sec1[32], sec2[32], sec_ref[32], raw[2 * BK_L], uncomp[2 * BK_L + 1];
    BK_PUBKEY pka, pkb, pk_shared, pk_zero;
    int seen_y_parity = 0;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    CHECK_T(BK_FN(ecdh_hash_function_default) == BK_FN(ecdh_hash_function_sha256), "ecdh default == sha256", 0);

    memset(zero, 0, sizeof(zero));
    memset(over_sk, 0xff, sizeof(over_sk));
    memset(&pk_zero, 0, sizeof(pk_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    /* Commutativity + exact match with SHA256(compressed(ska*pkb)) across 12 keypairs
     * covering both even and odd shared-point y parities. */
    for (i = 0; i < 12; i++) {
        unsigned char comp[BK_L];
        size_t len;
        secp256k1_sha256 sha;
        int j;
        for (j = 0; j < BK_L; j++) {
            ska[j] = (unsigned char)((i + 1) * 37 + j * 13);
            skb[j] = (unsigned char)((i + 2) * 53 + j * 17);
        }
        ska[0] &= 0x3f;
        skb[0] &= 0x3f;
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pka, ska) == 1, "ecdh pka", i);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pkb, skb) == 1, "ecdh pkb", i);
        CHECK_T(BK_FN(ecdh)(ctx, sec1, &pkb, ska, NULL, NULL) == 1, "ecdh a*B", i);
        CHECK_T(BK_FN(ecdh)(ctx, sec2, &pka, skb, NULL, NULL) == 1, "ecdh b*A", i);
        CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh commutative", i);

        pk_shared = pkb;
        CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk_shared, ska) == 1, "ecdh ref mul", i);
        len = sizeof(comp);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk_shared, BK_EC_COMPRESSED) == 1, "ecdh ref comp", i);
        seen_y_parity |= (comp[0] & 0x80) ? 2 : 1;
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, comp, BK_L);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, sec_ref);
        CHECK_T(memcmp(sec1, sec_ref, 32) == 0, "ecdh == SHA256(comp)", i);
    }
    CHECK_T(seen_y_parity == 3, "ecdh hit both shared y parities", seen_y_parity);

    /* Seeded randomized ECDH commutativity rounds. */
    for (i = 0; i < test_count; i++) {
        unsigned char rska[BK_L], rskb[BK_L], rs1[32], rs2[32];
        BK_PUBKEY rpka, rpkb;
        test_rand_seckey(rska);
        test_rand_seckey(rskb);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &rpka, rska) == 1, "rand ecdh pka", i);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &rpkb, rskb) == 1, "rand ecdh pkb", i);
        CHECK_T(BK_FN(ecdh)(ctx, rs1, &rpkb, rska, NULL, NULL) == 1, "rand ecdh a*B", i);
        CHECK_T(BK_FN(ecdh)(ctx, rs2, &rpka, rskb, NULL, NULL) == 1, "rand ecdh b*A", i);
        CHECK_T(memcmp(rs1, rs2, 32) == 0, "rand ecdh eq", i);
    }

    /* Forwarding wrapper and context_static both match default; custom raw hashfp matches uncompressed coords; fail hashfp returns 0. */
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, test_ecdh_hash_forward, NULL) == 1, "ecdh forward", 0);
    CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh forward eq", 0);
    CHECK_T(BK_FN(ecdh)(BK_FN(context_static), sec2, &pkb, ska, NULL, NULL) == 1, "ecdh static ctx", 0);
    CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh static ctx eq", 0);
    {
        int calls = 0;
        size_t ulen = sizeof(uncomp);
        CHECK_T(BK_FN(ecdh)(ctx, raw, &pkb, ska, test_ecdh_hash_raw, &calls) == 1 && calls == 1, "ecdh raw", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &ulen, &pk_shared, BK_EC_UNCOMPRESSED) == 1, "ecdh uncomp", 0);
        CHECK_T(memcmp(raw, uncomp + 1, 2 * BK_L) == 0, "ecdh raw x||y exact", 0);
    }
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, test_ecdh_hash_fail, NULL) == 0, "ecdh hashfp fail", 0);

    /* Custom SHA256 compression callback is honored by default ecdh. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, NULL, NULL) == 1, "ecdh custom sha256", 0);
    CHECK_T(test_sha256_count > 0 && memcmp(sec1, sec2, 32) == 0, "ecdh custom sha256 used & exact", 0);
    BK_FN(context_set_sha256_compression)(ctx, NULL);

    /* Invalid scalars (0, n, 0xff..ff) return 0. */
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, zero, NULL, NULL) == 0, "ecdh sk=0 fails", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, order, NULL, NULL) == 0, "ecdh sk=n fails", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, over_sk, NULL, NULL) == 0, "ecdh sk=0xff fails", 0);

    /* Illegal-argument callback checks. */
    ecount = 0;
    CHECK_T(BK_FN(ecdh)(ctx, NULL, &pkb, ska, NULL, NULL) == 0 && ecount == 1, "ecdh null out", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, NULL, ska, NULL, NULL) == 0 && ecount == 2, "ecdh null pk", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, NULL, NULL, NULL) == 0 && ecount == 3, "ecdh null sk", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pk_zero, ska, NULL, NULL) == 0 && ecount == 4, "ecdh zero pk", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_RECOVERY
static void test_recovery_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk[BK_L], msg[BK_L], zero[BK_L], order[BK_L];
    unsigned char compact[2 * BK_L], compact2[2 * BK_L];
    BK_PUBKEY pk, rec_pk, pk_zero;
    BK_ECDSA_SIGNATURE sig, sig_conv, sig_norm;
    BK_ECDSA_RECOVERABLE_SIGNATURE rsig, rsig2, rsig_zero;
    int recid, recid2, seen_recid = 0;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    memset(zero, 0, sizeof(zero));
    memset(&pk_zero, 0, sizeof(pk_zero));
    memset(&rsig_zero, 0, sizeof(rsig_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    /* Sign + recover + serialize/parse + convert across 16 keys/messages. */
    for (i = 0; i < 16; i++) {
        int j;
        for (j = 0; j < BK_L; j++) {
            sk[j] = (unsigned char)((i + 1) * 29 + j * 11);
            msg[j] = (unsigned char)((i + 3) * 41 + j * 7) | 1;
        }
        sk[0] &= 0x3f;
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "rec pk_create", i);
        CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, sk, NULL, NULL) == 1, "rec sign", i);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "rec ref sign", i);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig) == 1, "rec convert", i);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "rec ser ref", i);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig_conv) == 1, "rec ser conv", i);
        CHECK_T(memcmp(compact, compact2, 2 * BK_L) == 0, "rec convert == ecdsa_sign", i);

        CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact2, &recid, &rsig) == 1, "rec ser compact", i);
        CHECK_T(recid >= 0 && recid <= 3 && memcmp(compact, compact2, 2 * BK_L) == 0, "rec ser compact eq", i);
        seen_recid |= (1 << recid);

        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact2, recid) == 1, "rec parse compact", i);
        CHECK_T(memcmp(&rsig, &rsig2, sizeof(rsig)) == 0, "rec memcmp identical", i);

        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec recover", i);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec recovered pk == pk", i);

        /* Wrong parity recid recovers a different pubkey. */
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact2, recid ^ 1) == 1, "rec parse wrong recid", i);
        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec wrong recid recovers other", i);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) != 0, "rec wrong recid != pk", i);
    }
    CHECK_T((seen_recid & 3) == 3, "rec hit both recid 0 and 1", seen_recid);

    /* High-S recoverable signature: negate s and flip recid^1 -> recovers same pk,
     * fails verify until normalized. */
    {
        secp256k1_scalar r, s;
        secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, &rsig);
        secp256k1_scalar_negate(&s, &s);
        secp256k1_ecdsa_recoverable_signature_save(&rsig2, &r, &s, recid ^ 1);
        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec high-S recovers", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec high-S pk == pk", 0);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig2) == 1, "rec high-S convert", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_conv, msg, &pk) == 0, "rec high-S unnormalized fails verify", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_conv) == 1, "rec high-S normalize", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_norm, msg, &pk) == 1, "rec high-S normalized verifies", 0);
    }

    /* Deterministic test of recid == 2 and recid == 3 (R.x >= n) and recid >= 2
     * overflow rejection when sigr >= p - n. */
    {
        secp256k1_fe x = secp256k1_ecdsa_const_order_as_fe;
        secp256k1_ge R, P, negG_ge;
        secp256k1_gej Rj, Pj, negG;
        secp256k1_scalar sigr, sigs, rinv, m;
        unsigned char xbytes[BK_L], mbytes[BK_L];
        int over = 0, tries = 0, odd;

        secp256k1_fe_add_int(&x, 1);
        secp256k1_fe_normalize_var(&x);
        while (!secp256k1_ge_set_xo_var(&R, &x, 0)) {
            secp256k1_fe_add_int(&x, 1);
            secp256k1_fe_normalize_var(&x);
            tries++;
            CHECK_T(tries < 100, "rec find x > n", tries);
        }
        secp256k1_fe_get_bytes(xbytes, &R.x);
        secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
        CHECK_T(over == 1 && !secp256k1_scalar_is_zero(&sigr), "rec R.x > n", 0);
        secp256k1_scalar_set_int(&sigs, 1);
        secp256k1_scalar_set_int(&m, 2); /* bits2int(2) == 1 */
        secp256k1_scalar_get_bytes(mbytes, &m);
        secp256k1_ge_neg(&negG_ge, &secp256k1_ge_const_g);
        secp256k1_gej_set_ge(&negG, &negG_ge);
        secp256k1_scalar_inverse_var(&rinv, &sigr);

        for (odd = 0; odd <= 1; odd++) {
            CHECK_T(secp256k1_ge_set_xo_var(&R, &x, odd) == 1, "rec set R parity", odd);
            secp256k1_gej_add_ge_var(&Rj, &negG, &R, NULL);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL);
            secp256k1_ge_set_gej_var(&P, &Pj);
            secp256k1_pubkey_save(&pk, &P);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, 2 | odd);
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 1, "rec recid 2/3 ok", odd);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec recid 2/3 pk exact", odd);
            CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig2) == 1, "rec recid 2/3 convert", odd);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_conv, mbytes, &pk) == 1, "rec recid 2/3 verifies", odd);
        }

        /* recid = 2 with exact sigr == p - n AND sigr = (p - n) + G.x must both fail and zero pubkey. */
        {
            secp256k1_fe xwrap = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe_normalize_var(&xwrap);
            secp256k1_fe_get_bytes(xbytes, &xwrap);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0 && !secp256k1_scalar_is_zero(&sigr), "rec exact p-n < n", 0);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, 2);
            memset(&rec_pk, 0xaa, sizeof(rec_pk));
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 0, "rec recid>=2 r==p-n fails", 0);
            CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec r==p-n clears pk", 0);

            secp256k1_fe_add(&xwrap, &secp256k1_ge_const_g.x);
            secp256k1_fe_normalize_var(&xwrap);
            secp256k1_fe_get_bytes(xbytes, &xwrap);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0, "rec wrap sigr < n", 0);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, 2);
            memset(&rec_pk, 0xaa, sizeof(rec_pk));
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 0, "rec recid>=2 r>=p-n fails", 0);
            CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec fail clears pk", 0);
        }

        /* Recovery-to-infinity rejection (E-2): R = G, s = 1, bits2int(m) = 1 ->
         * P = r^-1 * (1*G - 1*G) = O must fail and zero rec_pk. */
        {
            secp256k1_fe gx = secp256k1_ge_const_g.x;
            int g_odd;
            secp256k1_fe_normalize_var(&gx);
            secp256k1_fe_get_bytes(xbytes, &gx);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            g_odd = secp256k1_fe_is_odd(&secp256k1_ge_const_g.y);
            secp256k1_scalar_set_int(&sigs, 1);
            secp256k1_scalar_set_int(&m, 2); /* bits2int(2) == 1 */
            secp256k1_scalar_get_bytes(mbytes, &m);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, (over ? 2 : 0) | g_odd);
            memset(&rec_pk, 0xaa, sizeof(rec_pk));
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 0, "rec infinity P fails", 0);
            CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec infinity clears pk", 0);
        }
    }

    /* Zero r/s and overflow / exact group-order r/s edge cases (M-8/T-05). */
    memset(compact, 0, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 1, "rec parse zero", 0);
    memset(&rec_pk, 0xaa, sizeof(rec_pk));
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 0, "rec zero fails", 0);
    CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec zero clears pk", 0);

    memset(compact, 0xff, sizeof(compact));
    memset(&rsig2, 0xaa, sizeof(rsig2));
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0, "rec parse overflow fails", 0);
    CHECK_T(memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse overflow clears", 0);
    {
        unsigned char one_b[BK_L], nm1_b[BK_L];
        secp256k1_scalar sc_nm1;
        memset(one_b, 0, sizeof(one_b));
        one_b[BK_L - 1] = 1;
        secp256k1_scalar_set_int(&sc_nm1, 1);
        secp256k1_scalar_negate(&sc_nm1, &sc_nm1);
        secp256k1_scalar_get_bytes(nm1_b, &sc_nm1);
        memcpy(compact, order, BK_L); memcpy(compact + BK_L, one_b, BK_L);
        memset(&rsig2, 0xaa, sizeof(rsig2));
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0 && memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse r=n,s=1 fails", 0);
        memcpy(compact, one_b, BK_L); memcpy(compact + BK_L, order, BK_L);
        memset(&rsig2, 0xaa, sizeof(rsig2));
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0 && memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse r=1,s=n fails", 0);
        memcpy(compact, order, BK_L); memcpy(compact + BK_L, nm1_b, BK_L);
        memset(&rsig2, 0xaa, sizeof(rsig2));
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0 && memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse r=n,s=n-1 fails", 0);
        memcpy(compact, nm1_b, BK_L); memcpy(compact + BK_L, order, BK_L);
        memset(&rsig2, 0xaa, sizeof(rsig2));
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0 && memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse r=n-1,s=n fails", 0);
        memcpy(compact, nm1_b, BK_L); memcpy(compact + BK_L, nm1_b, BK_L);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 1, "rec parse r=n-1,s=n-1 ok", 0);
    }

    /* Sign failures: invalid seckey (0, n) and failing noncefp. */
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, zero, NULL, NULL) == 0, "rec sign sk=0 fails", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, order, NULL, NULL) == 0, "rec sign sk=n fails", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, sk, test_nonce_fail, NULL) == 0, "rec sign noncefp fail", 0);
    memset(&rsig2, 0xaa, sizeof(rsig2));
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, sk, test_nonce_32only, NULL) == 0, "rec sign noncefp 32only fails", 0);
    CHECK_T(memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec sign noncefp 32only clears", 0);
    memset(&rsig2, 0xaa, sizeof(rsig2));
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, sk, test_nonce_32tail, NULL) == 0, "rec sign noncefp 32tail fails", 0);
    CHECK_T(memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec sign noncefp 32tail clears", 0);

    /* Illegal-argument callback checks. */
    ecount = 0;
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(&static_copy, &rsig2, msg, sk, NULL, NULL) == 0 && ecount == 1, "rec sign static", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, -1) == 0 && ecount == 2, "rec parse recid -1", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 4) == 0 && ecount == 3, "rec parse recid 4", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, NULL, compact, 0) == 0 && ecount == 4, "rec parse null sig", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, NULL, 0) == 0 && ecount == 5, "rec parse null in", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, NULL, &recid2, &rsig) == 0 && ecount == 6, "rec ser null out", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, NULL, &rsig) == 0 && ecount == 7, "rec ser null recid", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, &recid2, NULL) == 0 && ecount == 8, "rec ser null sig", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, NULL, &rsig) == 0 && ecount == 9, "rec conv null out", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig, NULL) == 0 && ecount == 10, "rec conv null in", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, NULL, msg, sk, NULL, NULL) == 0 && ecount == 11, "rec sign null sig", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, NULL, sk, NULL, NULL) == 0 && ecount == 12, "rec sign null msg", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, NULL, NULL, NULL) == 0 && ecount == 13, "rec sign null sk", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, NULL, &rsig, msg) == 0 && ecount == 14, "rec recover null pk", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, NULL, msg) == 0 && ecount == 15, "rec recover null sig", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig, NULL) == 0 && ecount == 16, "rec recover null msg", 0);
    /* Corrupted recid >= 4 in opaque struct triggers ARG_CHECK. */
    rsig2 = rsig;
    rsig2.data[2 * BK_L] = 4;
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 0 && ecount == 17, "rec recover bad recid", 0);

    /* Seeded randomized ECDSA recovery rounds. */
    for (i = 0; i < test_count; i++) {
        unsigned char rsk[BK_L], rmsg[BK_L], rcomp[2 * BK_L];
        int rrecid = -1;
        BK_PUBKEY rpk, rrec_pk;
        BK_ECDSA_RECOVERABLE_SIGNATURE rrsig, rrsig2;
        BK_ECDSA_SIGNATURE rconv;
        test_rand_seckey(rsk);
        bk_testrand_bytes_test(rmsg, BK_L);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &rpk, rsk) == 1, "rand rec pk", i);
        CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rrsig, rmsg, rsk, NULL, NULL) == 1, "rand rec sign", i);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, rcomp, &rrecid, &rrsig) == 1, "rand rec ser", i);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rrsig2, rcomp, rrecid) == 1, "rand rec parse", i);
        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rrec_pk, &rrsig2, rmsg) == 1, "rand rec recover", i);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rrec_pk, &rpk) == 0, "rand rec pk eq", i);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &rconv, &rrsig2) == 1, "rand rec conv", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &rconv, rmsg, &rpk) == 1, "rand rec verify", i);
    }

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_MUSIG
static void test_musig_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk[5][BK_L];
    unsigned char zero[sizeof(BK_MUSIG_KEYAGG_CACHE)];
    unsigned char maxbuf[2 * BK_L];
    unsigned char order[BK_L];
    unsigned char msg[32], msg2[32], extra[32];
    unsigned char secrand[5][BK_L];
    BK_KEYPAIR kp[5], kp_invalid;
    BK_PUBKEY pk[5], pk_invalid, agg_pk, agg_pk2, pk_get;
    const BK_PUBKEY *pk_ptrs[5];
    BK_MUSIG_KEYAGG_CACHE cache, cache2, cache_invalid;
    BK_MUSIG_SECNONCE secnonce[5], secnonce_tmp, secnonce_invalid;
    BK_MUSIG_PUBNONCE pubnonce[5], pubnonce_invalid;
    const BK_MUSIG_PUBNONCE *pubnonce_ptrs[5];
    BK_MUSIG_AGGNONCE aggnonce, aggnonce_invalid;
    BK_MUSIG_SESSION session, session_invalid;
    BK_MUSIG_PARTIAL_SIG psig[5], psig_invalid;
    const BK_MUSIG_PARTIAL_SIG *psig_ptrs[5];
    unsigned char sig[2 * BK_L];
    unsigned char pubnonce_ser[2 * BK_L], aggnonce_ser[2 * BK_L], psig_ser[BK_L];
    int i, j;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);

    memset(zero, 0, sizeof(zero));
    memset(maxbuf, 0xff, sizeof(maxbuf));
    memset(&kp_invalid, 0, sizeof(kp_invalid));
    memset(&pk_invalid, 0, sizeof(pk_invalid));
    memset(&cache_invalid, 0, sizeof(cache_invalid));
    memset(&secnonce_invalid, 0, sizeof(secnonce_invalid));
    memset(&pubnonce_invalid, 0, sizeof(pubnonce_invalid));
    memset(&aggnonce_invalid, 0, sizeof(aggnonce_invalid));
    memset(&session_invalid, 0, sizeof(session_invalid));
    memset(&psig_invalid, 0, sizeof(psig_invalid));

    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    for (i = 0; i < 32; i++) {
        msg[i] = (unsigned char)(i * 11 + 3);
        msg2[i] = (unsigned char)(i * 17 + 9);
        extra[i] = (unsigned char)(i * 23 + 5);
    }
    for (i = 0; i < 5; i++) {
        for (j = 0; j < BK_L; j++) {
            sk[i][j] = (unsigned char)((i + 1) * 37 + j * 13 + 7);
            secrand[i][j] = (unsigned char)((i + 1) * 41 + j * 7 + 1);
        }
        sk[i][0] &= 0x3f;
        CHECK_T(BK_FN(keypair_create)(ctx, &kp[i], sk[i]) == 1, "musig kp create", i);
        CHECK_T(BK_FN(keypair_pub)(ctx, &pk[i], &kp[i]) == 1, "musig kp pub", i);
        pk_ptrs[i] = &pk[i];
        pubnonce_ptrs[i] = &pubnonce[i];
        psig_ptrs[i] = &psig[i];
    }

    /* 1. Multi-signer sessions for 1, 2, 3, and 5 signers (mix of nonce_gen
     *    and nonce_gen_counter, NULL vs non-NULL optional arguments). */
    {
        static const int counts[4] = { 1, 2, 3, 5 };
        int c;
        for (c = 0; c < 4; c++) {
            int n = counts[c];
            CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptrs, (size_t)n) == 1, "musig agg", n);
            CHECK_T(BK_FN(musig_pubkey_get)(ctx, &pk_get, &cache) == 1, "musig pk get", n);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &agg_pk, &pk_get) == 0, "musig pk get eq", n);

            for (i = 0; i < n; i++) {
                unsigned char sr[BK_L];
                memcpy(sr, secrand[i], BK_L);
                sr[0] ^= (unsigned char)n;
                if ((i & 1) == 0) {
                    CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[i], &pubnonce[i], sr,
                            (i == 0) ? sk[i] : NULL, &pk[i],
                            (c & 1) ? msg : NULL, (c & 1) ? &cache : NULL,
                            (c & 1) ? extra : NULL) == 1, "musig nonce_gen", i);
                    CHECK_T(memcmp(sr, zero, BK_L) == 0, "musig nonce_gen zeroes sr", i);
                } else {
                    CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[i], &pubnonce[i],
                            (uint64_t)(100 * n + i), &kp[i],
                            (c & 1) ? msg : NULL, (c & 1) ? &cache : NULL,
                            (c & 1) ? extra : NULL) == 1, "musig nonce_gen_counter", i);
                }
            }
            CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, (size_t)n) == 1, "musig nonce_agg", n);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig nonce_process", n);

            for (i = 0; i < n; i++) {
                CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[i], &secnonce[i], &kp[i], &cache, &session) == 1, "musig partial_sign", i);
                CHECK_T(memcmp(&secnonce[i], zero, sizeof(secnonce[i])) == 0, "musig secnonce zeroed", i);
                CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[i], &pubnonce[i], &pk[i], &cache, &session) == 1, "musig psig verify", i);
            }
            if (n >= 2) {
                CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[1], &pubnonce[0], &pk[0], &cache, &session) == 0, "musig wrong psig fails", n);
                CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk[0], &cache, &session) == 0, "musig wrong pubnonce fails", n);
                CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[0], &pk[1], &cache, &session) == 0, "musig wrong pk fails", n);
            }
            CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, (size_t)n) == 1, "musig psig agg", n);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg, 32, &agg_pk) == 1, "musig final schnorr verify", n);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg2, 32, &agg_pk) == 0, "musig wrong msg fails", n);
        }
    }

    /* 2. Order sensitivity, ec_pubkey_sort invariance, and duplicate keys
     *    (including all-identical keys where second_pk is infinity). */
    {
        const BK_PUBKEY *ord1[3], *ord2[3], *dup_all[3], *dup_mix[4];
        BK_PUBKEY agg1, agg2;
        ord1[0] = &pk[0]; ord1[1] = &pk[1]; ord1[2] = &pk[2];
        ord2[0] = &pk[2]; ord2[1] = &pk[0]; ord2[2] = &pk[1];
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg1, NULL, ord1, 3) == 1, "musig ord1", 0);
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg2, NULL, ord2, 3) == 1, "musig ord2", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &agg1, &agg2) != 0, "musig order matters", 0);
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ord1, 3) == 1, "musig sort1", 0);
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ord2, 3) == 1, "musig sort2", 0);
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg1, NULL, ord1, 3) == 1, "musig sorted1", 0);
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg2, NULL, ord2, 3) == 1, "musig sorted2", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &agg1, &agg2) == 0, "musig sorted equal", 0);

        /* All identical keys: second_pk is infinity; signing with 3 identical signers works. */
        dup_all[0] = &pk[0]; dup_all[1] = &pk[0]; dup_all[2] = &pk[0];
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, dup_all, 3) == 1, "musig dup_all agg", 0);
        for (i = 0; i < 3; i++) {
            CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[i], &pubnonce[i], (uint64_t)(500 + i), &kp[0], msg, &cache, NULL) == 1, "musig dup_all ng", i);
        }
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 3) == 1, "musig dup_all nagg", 0);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig dup_all proc", 0);
        for (i = 0; i < 3; i++) {
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[i], &secnonce[i], &kp[0], &cache, &session) == 1, "musig dup_all sign", i);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[i], &pubnonce[i], &pk[0], &cache, &session) == 1, "musig dup_all ver", i);
        }
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, 3) == 1, "musig dup_all sagg", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg, 32, &agg_pk) == 1, "musig dup_all schnorr", 0);

        /* Mixed duplicates [pk0, pk0, pk1, pk1]: pk1 is second_pk. */
        dup_mix[0] = &pk[0]; dup_mix[1] = &pk[0]; dup_mix[2] = &pk[1]; dup_mix[3] = &pk[1];
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, dup_mix, 4) == 1, "musig dup_mix agg", 0);
        for (i = 0; i < 4; i++) {
            int who = (i < 2) ? 0 : 1;
            CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[i], &pubnonce[i], (uint64_t)(600 + i), &kp[who], msg, &cache, NULL) == 1, "musig dup_mix ng", i);
        }
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 4) == 1, "musig dup_mix nagg", 0);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig dup_mix proc", 0);
        for (i = 0; i < 4; i++) {
            int who = (i < 2) ? 0 : 1;
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[i], &secnonce[i], &kp[who], &cache, &session) == 1, "musig dup_mix sign", i);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[i], &pubnonce[i], &pk[who], &cache, &session) == 1, "musig dup_mix ver", i);
        }
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, 4) == 1, "musig dup_mix sagg", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg, 32, &agg_pk) == 1, "musig dup_mix schnorr", 0);
    }

    /* 3. Chained plain EC tweaks, zero tweak, overflow tweak, and negating tweak. */
    {
        unsigned char tw1[BK_L], tw2[BK_L];
        BK_PUBKEY expected_pk, out_pk;
        for (i = 0; i < BK_L; i++) {
            tw1[i] = (unsigned char)(i * 19 + 11);
            tw2[i] = (unsigned char)(i * 29 + 3);
        }
        tw1[0] &= 0x3f;
        tw2[0] &= 0x3f;

        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &expected_pk, &cache, pk_ptrs, 3) == 1, "musig tw agg", 0);
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &out_pk, &cache, tw1) == 1, "musig tw1", 0);
        CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &expected_pk, tw1) == 1, "ref tw1", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &out_pk, &expected_pk) == 0, "musig tw1 eq", 0);
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, NULL, &cache, tw2) == 1, "musig tw2 null out", 0);
        CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &expected_pk, tw2) == 1, "ref tw2", 0);
        CHECK_T(BK_FN(musig_pubkey_get)(ctx, &out_pk, &cache) == 1, "musig tw2 get", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &out_pk, &expected_pk) == 0, "musig tw2 eq", 0);

        /* Zero tweak is a no-op. */
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &out_pk, &cache, zero) == 1, "musig tw0", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &out_pk, &expected_pk) == 0, "musig tw0 eq", 0);

        /* Overflow tweak fails and zeroes out_pk without corrupting cache. */
        cache2 = cache;
        memset(&out_pk, 0xaa, sizeof(out_pk));
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &out_pk, &cache, order) == 0, "musig tw order fails", 0);
        CHECK_T(memcmp(&out_pk, zero, sizeof(out_pk)) == 0, "musig tw order clears out", 0);
        CHECK_T(memcmp(&cache, &cache2, sizeof(cache)) == 0, "musig tw order keeps cache", 0);

        /* Sign and verify with the double-tweaked cache. */
        for (i = 0; i < 3; i++) {
            CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[i], &pubnonce[i], (uint64_t)(700 + i), &kp[i], msg, &cache, NULL) == 1, "musig tw ng", i);
        }
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 3) == 1, "musig tw nagg", 0);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig tw proc", 0);
        for (i = 0; i < 3; i++) {
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[i], &secnonce[i], &kp[i], &cache, &session) == 1, "musig tw sign", i);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[i], &pubnonce[i], &pk[i], &cache, &session) == 1, "musig tw ver", i);
        }
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, 3) == 1, "musig tw sagg", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg, 32, &expected_pk) == 1, "musig tw schnorr", 0);

        /* Single-key negation tweak makes Q = O and must fail cleanly. */
        {
            secp256k1_scalar d0, mu0, neg_q;
            bk_keyagg_cache_internal ci;
            secp256k1_ge p0;
            unsigned char neg_tw[BK_L];
            CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk2, &cache2, pk_ptrs, 1) == 1, "musig 1-key agg", 0);
            CHECK_T(bk_keyagg_cache_load(ctx, &ci, &cache2) == 1, "musig load ci", 0);
            CHECK_T(secp256k1_pubkey_load(ctx, &p0, &pk[0]) == 1, "musig load p0", 0);
            bk_musig_keyaggcoef(secp256k1_get_hash_context(ctx), &mu0, &ci, &p0);
            secp256k1_scalar_set_bytes(&d0, sk[0], NULL);
            secp256k1_scalar_mul(&neg_q, &d0, &mu0);
            secp256k1_scalar_negate(&neg_q, &neg_q);
            secp256k1_scalar_get_bytes(neg_tw, &neg_q);
            memset(&out_pk, 0xaa, sizeof(out_pk));
            CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &out_pk, &cache2, neg_tw) == 0, "musig neg tweak fails", 0);
            CHECK_T(memcmp(&out_pk, zero, sizeof(out_pk)) == 0, "musig neg tweak clears out", 0);
        }
    }

    /* 4. Serialization / parsing round-trips and infinity aggnonce fallback to G. */
    {
        BK_MUSIG_PUBNONCE pn_parsed, inf_pn[2];
        const BK_MUSIG_PUBNONCE *inf_ptrs[2];
        BK_MUSIG_AGGNONCE an_parsed, inf_an;
        BK_MUSIG_PARTIAL_SIG ps_parsed;
        BK_MUSIG_SESSION inf_session;
        bk_musig_session_internal si;
        secp256k1_ge ge_pts[2], g_pt;
        unsigned char g_ser[BK_L];

        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptrs, 2) == 1, "musig ser agg", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[0], &pubnonce[0], 900, &kp[0], msg, &cache, NULL) == 1, "musig ser ng0", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[1], &pubnonce[1], 901, &kp[1], msg, &cache, NULL) == 1, "musig ser ng1", 0);

        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pubnonce_ser, &pubnonce[0]) == 1, "musig pn ser", 0);
        CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, &pn_parsed, pubnonce_ser) == 1, "musig pn parse", 0);
        CHECK_T(memcmp(&pn_parsed, &pubnonce[0], sizeof(pn_parsed)) == 0, "musig pn roundtrip", 0);
        /* Zero bytes and x >= p are invalid for pubnonce. */
        CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, &pn_parsed, zero) == 0, "musig pn zero fails", 0);
        CHECK_T(memcmp(&pn_parsed, zero, sizeof(pn_parsed)) == 0, "musig pn fail clears", 0);
        {
            unsigned char bad_pn[2 * BK_L];
            secp256k1_fe p_minus_1;
            int bi;
            memcpy(bad_pn, pubnonce_ser, 2 * BK_L);
            memset(bad_pn, 0xff, BK_L);
            bad_pn[0] = 0x7f; /* 2^(8*L-1) - 1 >= p */
            CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, &pn_parsed, bad_pn) == 0, "musig pn x>=p fails", 0);
            /* Exact x = p (p = (p - 1) + 1): rejects exact boundary overflow. */
            secp256k1_fe_set_int(&p_minus_1, 1);
            secp256k1_fe_negate(&p_minus_1, &p_minus_1, 1);
            secp256k1_fe_normalize_var(&p_minus_1);
            secp256k1_fe_get_bytes(bad_pn, &p_minus_1);
            for (bi = BK_L - 1; bi >= 0; bi--) {
                bad_pn[bi]++;
                if (bad_pn[bi] != 0) break;
            }
            CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, &pn_parsed, bad_pn) == 0, "musig pn x==p fails", 0);
        }

        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 2) == 1, "musig an agg", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, aggnonce_ser, &aggnonce) == 1, "musig an ser", 0);
        CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_parsed, aggnonce_ser) == 1, "musig an parse", 0);
        CHECK_T(memcmp(&an_parsed, &aggnonce, sizeof(an_parsed)) == 0, "musig an roundtrip", 0);

        /* Two canceling pubnonces aggregate to (O, O), serialize as 2*BK_L zeros,
         * parse back cleanly, and nonce_process falls back to G.
         * Partial signatures from matching canceling secnonces still verify
         * individually, while the aggregated signature fails schnorrsig_verify
         * because R = O != G. */
        CHECK_T(bk_musig_pubnonce_load(ctx, ge_pts, &pubnonce[0]) == 1, "musig load pn0", 0);
        inf_pn[0] = pubnonce[0];
        secp256k1_ge_neg(&ge_pts[0], &ge_pts[0]);
        secp256k1_ge_neg(&ge_pts[1], &ge_pts[1]);
        bk_musig_pubnonce_save(&inf_pn[1], ge_pts);
        inf_ptrs[0] = &inf_pn[0];
        inf_ptrs[1] = &inf_pn[1];
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &inf_an, inf_ptrs, 2) == 1, "musig inf nagg", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, aggnonce_ser, &inf_an) == 1, "musig inf ser", 0);
        CHECK_T(memcmp(aggnonce_ser, zero, 2 * BK_L) == 0, "musig inf ser is zeros", 0);
        CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_parsed, zero) == 1, "musig inf parse zeros", 0);
        CHECK_T(memcmp(&an_parsed, &inf_an, sizeof(an_parsed)) == 0, "musig inf roundtrip", 0);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &inf_session, &inf_an, msg, &cache) == 1, "musig inf process", 0);
        CHECK_T(bk_musig_session_load(ctx, &si, &inf_session) == 1, "musig inf load session", 0);
        g_pt = secp256k1_ge_const_g;
        secp256k1_eckey_pubkey_serialize_compressed(&g_pt, g_ser);
        CHECK_T(memcmp(si.fin_nonce, g_ser, BK_L) == 0, "musig inf fallback is G", 0);
        {
            /* Verify partial sigs in infinity-fallback session pass partial_sig_verify
             * while final aggregated sig fails schnorrsig_verify. */
            BK_MUSIG_SECNONCE sn_inf[2];
            secp256k1_scalar k_inf[2];
            secp256k1_ge pk_tmp;
            BK_MUSIG_PARTIAL_SIG ps_inf[2];
            const BK_MUSIG_PARTIAL_SIG *ps_inf_ptrs[2];
            unsigned char sig_inf[2 * BK_L];
            CHECK_T(bk_musig_secnonce_load(ctx, k_inf, &pk_tmp, &secnonce[0]) == 1, "musig inf load sn0", 0);
            sn_inf[0] = secnonce[0];
            secp256k1_scalar_negate(&k_inf[0], &k_inf[0]);
            secp256k1_scalar_negate(&k_inf[1], &k_inf[1]);
            CHECK_T(secp256k1_pubkey_load(ctx, &pk_tmp, &pk[1]) == 1, "musig inf load pk1", 0);
            bk_musig_secnonce_save(&sn_inf[1], k_inf, &pk_tmp);
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &ps_inf[0], &sn_inf[0], &kp[0], &cache, &inf_session) == 1, "musig inf ps0", 0);
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &ps_inf[1], &sn_inf[1], &kp[1], &cache, &inf_session) == 1, "musig inf ps1", 0);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &ps_inf[0], &inf_pn[0], &pk[0], &cache, &inf_session) == 1, "musig inf psv0", 0);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &ps_inf[1], &inf_pn[1], &pk[1], &cache, &inf_session) == 1, "musig inf psv1", 0);
            ps_inf_ptrs[0] = &ps_inf[0];
            ps_inf_ptrs[1] = &ps_inf[1];
            CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig_inf, &inf_session, ps_inf_ptrs, 2) == 1, "musig inf sagg", 0);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig_inf, msg, 32, &agg_pk) == 0, "musig inf final fails verify", 0);
        }

        /* Half-infinity aggnonce (R0 = O, R1 != O) round-trips and produces a valid signature. */
        {
            secp256k1_ge half_pts[2], pk_tmp;
            secp256k1_scalar k_half[2];
            BK_MUSIG_SECNONCE sn_h[2];
            BK_MUSIG_PUBNONCE pn_h[2];
            const BK_MUSIG_PUBNONCE *pn_h_ptrs[2];
            BK_MUSIG_AGGNONCE an_h, an_h2;
            BK_MUSIG_SESSION sess_h;
            BK_MUSIG_PARTIAL_SIG ps_h[2];
            const BK_MUSIG_PARTIAL_SIG *ps_h_ptrs[2];
            unsigned char an_h_ser[2 * BK_L], sig_h[2 * BK_L];
            CHECK_T(bk_musig_secnonce_load(ctx, k_half, &pk_tmp, &secnonce[0]) == 1, "musig half load sn0", 0);
            CHECK_T(bk_musig_pubnonce_load(ctx, half_pts, &pubnonce[0]) == 1, "musig half load pn0", 0);
            sn_h[0] = secnonce[0];
            pn_h[0] = pubnonce[0];
            /* Negate only k[0] / R[0], keep k[1] / R[1] so Ragg[0] == O and Ragg[1] == 2*R[1]. */
            secp256k1_scalar_negate(&k_half[0], &k_half[0]);
            secp256k1_ge_neg(&half_pts[0], &half_pts[0]);
            CHECK_T(secp256k1_pubkey_load(ctx, &pk_tmp, &pk[1]) == 1, "musig half load pk1", 0);
            bk_musig_secnonce_save(&sn_h[1], k_half, &pk_tmp);
            bk_musig_pubnonce_save(&pn_h[1], half_pts);
            pn_h_ptrs[0] = &pn_h[0]; pn_h_ptrs[1] = &pn_h[1];
            CHECK_T(BK_FN(musig_nonce_agg)(ctx, &an_h, pn_h_ptrs, 2) == 1, "musig half nagg", 0);
            CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, an_h_ser, &an_h) == 1, "musig half ser", 0);
            CHECK_T(memcmp(an_h_ser, zero, BK_L) == 0 && memcmp(an_h_ser + BK_L, zero, BK_L) != 0, "musig half ser format", 0);
            CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_h2, an_h_ser) == 1 && memcmp(&an_h2, &an_h, sizeof(an_h)) == 0, "musig half roundtrip", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &sess_h, &an_h, msg, &cache) == 1, "musig half proc", 0);
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &ps_h[0], &sn_h[0], &kp[0], &cache, &sess_h) == 1, "musig half ps0", 0);
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &ps_h[1], &sn_h[1], &kp[1], &cache, &sess_h) == 1, "musig half ps1", 0);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &ps_h[0], &pn_h[0], &pk[0], &cache, &sess_h) == 1, "musig half psv0", 0);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &ps_h[1], &pn_h[1], &pk[1], &cache, &sess_h) == 1, "musig half psv1", 0);
            ps_h_ptrs[0] = &ps_h[0]; ps_h_ptrs[1] = &ps_h[1];
            CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig_h, &sess_h, ps_h_ptrs, 2) == 1, "musig half sagg", 0);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig_h, msg, 32, &agg_pk) == 1, "musig half verify ok", 0);
        }

        /* Invalid point bytes in aggnonce (including 0x80 || 0^(L-1) in either half) must fail parse. */
        CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_parsed, maxbuf) == 0, "musig an invalid fails", 0);
        {
            unsigned char odd_zero[2 * BK_L];
            memset(odd_zero, 0, sizeof(odd_zero));
            odd_zero[0] = 0x80; /* x = 0 with odd y-parity bit is not infinity and not on curve */
            CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_parsed, odd_zero) == 0, "musig an 0x80||0 half0 fails", 0);
            odd_zero[0] = 0x00;
            odd_zero[BK_L] = 0x80;
            CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &an_parsed, odd_zero) == 0, "musig an 0x80||0 half1 fails", 0);
        }

        /* Partial sig serialize/parse round-trip and overflow rejection. */
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig ser proc", 0);
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce[0], &kp[0], &cache, &session) == 1, "musig ser sign0", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, psig_ser, &psig[0]) == 1, "musig ps ser", 0);
        CHECK_T(BK_FN(musig_partial_sig_parse)(ctx, &ps_parsed, psig_ser) == 1, "musig ps parse", 0);
        CHECK_T(memcmp(&ps_parsed, &psig[0], sizeof(ps_parsed)) == 0, "musig ps roundtrip", 0);
        memset(&ps_parsed, 0xaa, sizeof(ps_parsed));
        CHECK_T(BK_FN(musig_partial_sig_parse)(ctx, &ps_parsed, order) == 0, "musig ps overflow fails", 0);
        CHECK_T(memcmp(&ps_parsed, zero, sizeof(ps_parsed)) == 0, "musig ps overflow clears", 0);
    }

    /* 5. Independent Python KAT cross-check from bk/tools/gen_moduledata.py
     *    (2-of-2 with plain EC tweak, signer 0 via nonce_gen, signer 1 via nonce_gen_counter). */
    {
        unsigned char k_sk0[BK_L], k_sk1[BK_L], k_tw[BK_L], k_sr0[BK_L];
        unsigned char k_msg[32], k_ex0[32], k_ex1[32];
        unsigned char k_agg_ser[BK_L], k_an_ser[2 * BK_L], k_ps_ser[BK_L];
        size_t k_agg_len = sizeof(k_agg_ser);
        BK_KEYPAIR k_kp[2];
        BK_PUBKEY k_pk[2], k_agg_pk;
        const BK_PUBKEY *k_pk_ptrs[2];
        BK_MUSIG_KEYAGG_CACHE k_cache;
        BK_MUSIG_SECNONCE k_sn[2];
        BK_MUSIG_PUBNONCE k_pn[2];
        const BK_MUSIG_PUBNONCE *k_pn_ptrs[2];
        BK_MUSIG_AGGNONCE k_an;
        BK_MUSIG_SESSION k_sess;
        BK_MUSIG_PARTIAL_SIG k_ps[2];
        const BK_MUSIG_PARTIAL_SIG *k_ps_ptrs[2];

        for (i = 0; i < BK_L; i++) {
            k_sk0[i] = (unsigned char)(i * 19 + 3);
            k_sk1[i] = (unsigned char)(i * 23 + 11);
            k_tw[i]  = (unsigned char)(i * 7 + 5);
            k_sr0[i] = (unsigned char)(i * 17 + 1);
        }
        k_sk0[0] &= 0x3f;
        k_sk1[0] &= 0x3f;
        k_tw[0]  &= 0x3f;
        for (i = 0; i < 32; i++) {
            k_msg[i] = (unsigned char)(i * 13 + 9);
            k_ex0[i] = (unsigned char)(i * 29 + 2);
            k_ex1[i] = (unsigned char)(i * 31 + 4);
        }

        CHECK_T(BK_FN(keypair_create)(ctx, &k_kp[0], k_sk0) == 1, "musig kat kp0", 0);
        CHECK_T(BK_FN(keypair_create)(ctx, &k_kp[1], k_sk1) == 1, "musig kat kp1", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &k_pk[0], &k_kp[0]) == 1, "musig kat pk0", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &k_pk[1], &k_kp[1]) == 1, "musig kat pk1", 0);
        k_pk_ptrs[0] = &k_pk[0]; k_pk_ptrs[1] = &k_pk[1];
        k_pn_ptrs[0] = &k_pn[0]; k_pn_ptrs[1] = &k_pn[1];
        k_ps_ptrs[0] = &k_ps[0]; k_ps_ptrs[1] = &k_ps[1];

        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, NULL, &k_cache, k_pk_ptrs, 2) == 1, "musig kat agg", 0);
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &k_agg_pk, &k_cache, k_tw) == 1, "musig kat tweak", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, k_agg_ser, &k_agg_len, &k_agg_pk, BK_EC_COMPRESSED) == 1, "musig kat agg ser", 0);
        CHECK_T(memcmp(k_agg_ser, td_musig_agg_pk, BK_L) == 0, "musig kat agg_pk exact", 0);

        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &k_sn[0], &k_pn[0], k_sr0, k_sk0, &k_pk[0], k_msg, &k_cache, k_ex0) == 1, "musig kat ng0", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &k_sn[1], &k_pn[1], 7, &k_kp[1], k_msg, &k_cache, k_ex1) == 1, "musig kat ng1", 0);
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &k_an, k_pn_ptrs, 2) == 1, "musig kat nagg", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, k_an_ser, &k_an) == 1, "musig kat an ser", 0);
        CHECK_T(memcmp(k_an_ser, td_musig_aggnonce, 2 * BK_L) == 0, "musig kat aggnonce exact", 0);

        CHECK_T(BK_FN(musig_nonce_process)(ctx, &k_sess, &k_an, k_msg, &k_cache) == 1, "musig kat proc", 0);
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &k_ps[0], &k_sn[0], &k_kp[0], &k_cache, &k_sess) == 1, "musig kat sign0", 0);
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &k_ps[1], &k_sn[1], &k_kp[1], &k_cache, &k_sess) == 1, "musig kat sign1", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, k_ps_ser, &k_ps[0]) == 1 && memcmp(k_ps_ser, td_musig_psig0, BK_L) == 0, "musig kat psig0 exact", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, k_ps_ser, &k_ps[1]) == 1 && memcmp(k_ps_ser, td_musig_psig1, BK_L) == 0, "musig kat psig1 exact", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &k_ps[0], &k_pn[0], &k_pk[0], &k_cache, &k_sess) == 1, "musig kat ver0", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &k_ps[1], &k_pn[1], &k_pk[1], &k_cache, &k_sess) == 1, "musig kat ver1", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &k_sess, k_ps_ptrs, 2) == 1, "musig kat sagg", 0);
        CHECK_T(memcmp(sig, td_musig_sig, 2 * BK_L) == 0, "musig kat sig exact", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, k_msg, 32, &k_agg_pk) == 1, "musig kat schnorr verify", 0);

        /* Custom SHA-256 compression callback is honored throughout MuSig2. */
        {
            BK_CONTEXT *ctx_sha = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
            unsigned char sr_tmp[BK_L], sig_sha[2 * BK_L];
            for (i = 0; i < BK_L; i++) sr_tmp[i] = (unsigned char)(i * 17 + 1);
            BK_FN(context_set_sha256_compression)(ctx_sha, test_sha256_counting_compression);
            test_sha256_count = 0;
            CHECK_T(BK_FN(musig_pubkey_agg)(ctx_sha, NULL, &k_cache, k_pk_ptrs, 2) == 1, "musig sha agg", 0);
            CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx_sha, &k_agg_pk, &k_cache, k_tw) == 1, "musig sha tw", 0);
            CHECK_T(BK_FN(musig_nonce_gen)(ctx_sha, &k_sn[0], &k_pn[0], sr_tmp, k_sk0, &k_pk[0], k_msg, &k_cache, k_ex0) == 1, "musig sha ng0", 0);
            CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx_sha, &k_sn[1], &k_pn[1], 7, &k_kp[1], k_msg, &k_cache, k_ex1) == 1, "musig sha ng1", 0);
            CHECK_T(BK_FN(musig_nonce_agg)(ctx_sha, &k_an, k_pn_ptrs, 2) == 1, "musig sha nagg", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx_sha, &k_sess, &k_an, k_msg, &k_cache) == 1, "musig sha proc", 0);
            CHECK_T(BK_FN(musig_partial_sign)(ctx_sha, &k_ps[0], &k_sn[0], &k_kp[0], &k_cache, &k_sess) == 1, "musig sha sign0", 0);
            CHECK_T(BK_FN(musig_partial_sign)(ctx_sha, &k_ps[1], &k_sn[1], &k_kp[1], &k_cache, &k_sess) == 1, "musig sha sign1", 0);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx_sha, &k_ps[0], &k_pn[0], &k_pk[0], &k_cache, &k_sess) == 1, "musig sha ver0", 0);
            CHECK_T(BK_FN(musig_partial_sig_agg)(ctx_sha, sig_sha, &k_sess, k_ps_ptrs, 2) == 1, "musig sha sagg", 0);
            CHECK_T(test_sha256_count > 10, "musig sha callback invoked", 0);
            CHECK_T(memcmp(sig_sha, td_musig_sig, 2 * BK_L) == 0, "musig sha matches kat", 0);
            BK_FN(context_destroy)(ctx_sha);
        }
    }

    /* 6. Nonce generation failure cases, full-width L-byte session_secrand checks,
     *    and exhaustive ARG_CHECK tests. */
    {
        unsigned char sr_zero[BK_L], sr_ok[BK_L];
        const BK_PUBKEY *bad_pk_ptrs[2];
        const BK_MUSIG_PUBNONCE *bad_pn_ptrs[1];
        const BK_MUSIG_PARTIAL_SIG *bad_ps_ptrs[1];

        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptrs, 2) == 1, "musig err setup agg", 0);
        memset(sr_zero, 0, sizeof(sr_zero));
        memcpy(sr_ok, secrand[0], BK_L);

        /* All-zero session_secrand (L bytes) returns 0 without illegal_callback. */
        ecount = 0;
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[0], &pubnonce[0], sr_zero, sk[0], &pk[0], msg, &cache, extra) == 0 && ecount == 0, "musig ng zero sr fails", 0);
        CHECK_T(memcmp(&secnonce[0], zero, sizeof(secnonce[0])) == 0, "musig ng zero sr clears sn", 0);
        /* Non-zero only in tail bytes [32, BK_L) succeeds, zeroes all BK_L bytes,
         * and changing any byte in [32, BK_L) changes pubnonce for both seckey==NULL and seckey!=NULL. */
        {
            unsigned char sr_tail[BK_L], pn_a[2 * BK_L], pn_b[2 * BK_L];
            BK_MUSIG_PUBNONCE pna, pnb;
            int with_sk;
            for (with_sk = 0; with_sk <= 1; with_sk++) {
                const unsigned char *opt_sk = with_sk ? sk[0] : NULL;
                memset(sr_tail, 0, BK_L);
                sr_tail[BK_L - 1] = 1;
                CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[0], &pna, sr_tail, opt_sk, &pk[0], msg, &cache, extra) == 1, "musig ng tail sr ok", with_sk);
                CHECK_T(memcmp(sr_tail, zero, BK_L) == 0, "musig ng tail sr zeroes all L bytes", with_sk);
                memset(sr_tail, 0, BK_L);
                sr_tail[BK_L - 1] = 2;
                CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[0], &pnb, sr_tail, opt_sk, &pk[0], msg, &cache, extra) == 1, "musig ng tail sr2 ok", with_sk);
                CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_a, &pna) == 1, "musig ng tail ser a", with_sk);
                CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_b, &pnb) == 1, "musig ng tail ser b", with_sk);
                CHECK_T(memcmp(pn_a, pn_b, 2 * BK_L) != 0, "musig ng tail entropy affects pubnonce", with_sk);
            }
        }
        /* Invalid seckey (>= n) returns 0 without illegal_callback and does not zero sr_ok. */
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[0], &pubnonce[0], sr_ok, order, &pk[0], msg, &cache, extra) == 0 && ecount == 0, "musig ng bad sk fails", 0);
        CHECK_T(memcmp(&secnonce[0], zero, sizeof(secnonce[0])) == 0, "musig ng bad sk clears sn", 0);
        CHECK_T(memcmp(&pubnonce[0], zero, sizeof(pubnonce[0])) == 0, "musig ng bad sk clears pn", 0);
        CHECK_T(memcmp(sr_ok, secrand[0], BK_L) == 0, "musig ng bad sk keeps sr", 0);

        /* Setup valid session for ARG_CHECKs. */
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce[0], &pubnonce[0], sr_ok, sk[0], &pk[0], msg, &cache, extra) == 1, "musig err setup ng0", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce[1], &pubnonce[1], 1000, &kp[1], msg, &cache, extra) == 1, "musig err setup ng1", 0);
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 2) == 1, "musig err setup nagg", 0);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "musig err setup proc", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], &cache, &session) == 1, "musig err setup sign0", 0);

        /* Illegal callbacks across all API entry points. */
        ecount = 0;
        bad_pk_ptrs[0] = &pk[0]; bad_pk_ptrs[1] = NULL;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache2, NULL, 2) == 0 && ecount == 1, "arg agg null pks", 0);
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache2, pk_ptrs, 0) == 0 && ecount == 2, "arg agg n=0", 0);
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache2, bad_pk_ptrs, 2) == 0 && ecount == 3, "arg agg null elem", 0);
        bad_pk_ptrs[1] = &pk_invalid;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache2, bad_pk_ptrs, 2) == 0 && ecount == 4, "arg agg inv pk", 0);
        /* Identical invalid pubkeys skip the second_pk check and fail inside bk_musig_compute_pks_hash. */
        bad_pk_ptrs[0] = &pk_invalid; bad_pk_ptrs[1] = &pk_invalid;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache2, bad_pk_ptrs, 2) == 0 && ecount == 5, "arg agg inv pk hash", 0);

        CHECK_T(BK_FN(musig_pubkey_get)(ctx, NULL, &cache) == 0 && ecount == 6, "arg get null pk", 0);
        CHECK_T(BK_FN(musig_pubkey_get)(ctx, &agg_pk, NULL) == 0 && ecount == 7, "arg get null cache", 0);
        CHECK_T(BK_FN(musig_pubkey_get)(ctx, &agg_pk, &cache_invalid) == 0 && ecount == 8, "arg get inv cache", 0);

        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &agg_pk, NULL, zero) == 0 && ecount == 9, "arg tw null cache", 0);
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &agg_pk, &cache, NULL) == 0 && ecount == 10, "arg tw null tw", 0);
        CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &agg_pk, &cache_invalid, zero) == 0 && ecount == 11, "arg tw inv cache", 0);

        memcpy(sr_ok, secrand[0], BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(&static_copy, &secnonce_tmp, &pubnonce[0], sr_ok, sk[0], &pk[0], msg, &cache, extra) == 0 && ecount == 12, "arg ng static", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, NULL, &pubnonce[0], sr_ok, sk[0], &pk[0], msg, &cache, extra) == 0 && ecount == 13, "arg ng null sn", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce_tmp, NULL, sr_ok, sk[0], &pk[0], msg, &cache, extra) == 0 && ecount == 14, "arg ng null pn", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce_tmp, &pubnonce[0], NULL, sk[0], &pk[0], msg, &cache, extra) == 0 && ecount == 15, "arg ng null sr", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce_tmp, &pubnonce[0], sr_ok, sk[0], NULL, msg, &cache, extra) == 0 && ecount == 16, "arg ng null pk", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce_tmp, &pubnonce[0], sr_ok, sk[0], &pk_invalid, msg, &cache, extra) == 0 && ecount == 17, "arg ng inv pk", 0);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &secnonce_tmp, &pubnonce[0], sr_ok, sk[0], &pk[0], msg, &cache_invalid, extra) == 0 && ecount == 18, "arg ng inv cache", 0);

        CHECK_T(BK_FN(musig_nonce_gen_counter)(&static_copy, &secnonce_tmp, &pubnonce[0], 1, &kp[0], msg, &cache, extra) == 0 && ecount == 19, "arg ngc static", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, NULL, &pubnonce[0], 1, &kp[0], msg, &cache, extra) == 0 && ecount == 20, "arg ngc null sn", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce_tmp, NULL, 1, &kp[0], msg, &cache, extra) == 0 && ecount == 21, "arg ngc null pn", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce_tmp, &pubnonce[0], 1, NULL, msg, &cache, extra) == 0 && ecount == 22, "arg ngc null kp", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &secnonce_tmp, &pubnonce[0], 1, &kp_invalid, msg, &cache, extra) == 0 && ecount == 23, "arg ngc inv kp", 0);

        CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, NULL, pubnonce_ser) == 0 && ecount == 24, "arg pnp null pn", 0);
        CHECK_T(BK_FN(musig_pubnonce_parse)(ctx, &pubnonce[0], NULL) == 0 && ecount == 25, "arg pnp null in", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, NULL, &pubnonce[1]) == 0 && ecount == 26, "arg pns null out", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pubnonce_ser, NULL) == 0 && ecount == 27, "arg pns null pn", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pubnonce_ser, &pubnonce_invalid) == 0 && ecount == 28, "arg pns inv pn", 0);

        CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, NULL, aggnonce_ser) == 0 && ecount == 29, "arg anp null an", 0);
        CHECK_T(BK_FN(musig_aggnonce_parse)(ctx, &aggnonce, NULL) == 0 && ecount == 30, "arg anp null in", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, NULL, &aggnonce) == 0 && ecount == 31, "arg ans null out", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, aggnonce_ser, NULL) == 0 && ecount == 32, "arg ans null an", 0);
        CHECK_T(BK_FN(musig_aggnonce_serialize)(ctx, aggnonce_ser, &aggnonce_invalid) == 0 && ecount == 33, "arg ans inv an", 0);

        bad_pn_ptrs[0] = NULL;
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, NULL, pubnonce_ptrs, 2) == 0 && ecount == 34, "arg nagg null an", 0);
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, NULL, 2) == 0 && ecount == 35, "arg nagg null pns", 0);
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptrs, 0) == 0 && ecount == 36, "arg nagg n=0", 0);
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, bad_pn_ptrs, 1) == 0 && ecount == 37, "arg nagg null elem", 0);
        bad_pn_ptrs[0] = &pubnonce_invalid;
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &aggnonce, bad_pn_ptrs, 1) == 0 && ecount == 38, "arg nagg inv elem", 0);

        /* Use a scratch session_tmp so valid `session` stays intact for subsequent tests. */
        {
            BK_MUSIG_SESSION session_tmp;
            CHECK_T(BK_FN(musig_nonce_process)(ctx, NULL, &aggnonce, msg, &cache) == 0 && ecount == 39, "arg proc null sess", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session_tmp, NULL, msg, &cache) == 0 && ecount == 40, "arg proc null an", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session_tmp, &aggnonce_invalid, msg, &cache) == 0 && ecount == 41, "arg proc inv an", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session_tmp, &aggnonce, NULL, &cache) == 0 && ecount == 42, "arg proc null msg", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session_tmp, &aggnonce, msg, NULL) == 0 && ecount == 43, "arg proc null cache", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &session_tmp, &aggnonce, msg, &cache_invalid) == 0 && ecount == 44, "arg proc inv cache", 0);
        }

        /* partial_sign: reuse zeroed secnonce, NULL args, mismatched keypair, invalid structs. */
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_invalid, &kp[0], &cache, &session) == 0 && ecount == 45, "arg ps inv sn", 0);
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], NULL, &kp[0], &cache, &session) == 0 && ecount == 46, "arg ps null sn", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, NULL, &secnonce_tmp, &kp[0], &cache, &session) == 0 && ecount == 47, "arg ps null psig", 0);
        CHECK_T(memcmp(&secnonce_tmp, zero, sizeof(secnonce_tmp)) == 0, "arg ps still zeroes sn", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, NULL, &cache, &session) == 0 && ecount == 48, "arg ps null kp", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], NULL, &session) == 0 && ecount == 49, "arg ps null cache", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], &cache, NULL) == 0 && ecount == 50, "arg ps null sess", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[1], &cache, &session) == 0 && ecount == 51, "arg ps wrong kp", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp_invalid, &cache, &session) == 0 && ecount == 52, "arg ps inv kp", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], &cache_invalid, &session) == 0 && ecount == 53, "arg ps inv cache", 0);
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], &cache, &session_invalid) == 0 && ecount == 54, "arg ps inv sess", 0);
        /* secnonce with valid magic but zero scalars must fail ARG_CHECK. */
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
        memset(&secnonce_tmp.data[4], 0, 2 * BK_L);
        CHECK_T(BK_FN(musig_partial_sign)(ctx, &psig[0], &secnonce_tmp, &kp[0], &cache, &session) == 0 && ecount == 55, "arg ps zero scalars", 0);

        CHECK_T(BK_FN(musig_partial_sig_parse)(ctx, NULL, psig_ser) == 0 && ecount == 56, "arg psp null ps", 0);
        CHECK_T(BK_FN(musig_partial_sig_parse)(ctx, &psig[0], NULL) == 0 && ecount == 57, "arg psp null in", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, NULL, &psig[0]) == 0 && ecount == 58, "arg pss null out", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, psig_ser, NULL) == 0 && ecount == 59, "arg pss null ps", 0);
        CHECK_T(BK_FN(musig_partial_sig_serialize)(ctx, psig_ser, &psig_invalid) == 0 && ecount == 60, "arg pss inv ps", 0);

        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, NULL, &pubnonce[1], &pk[1], &cache, &session) == 0 && ecount == 61, "arg psv null ps", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig_invalid, &pubnonce[1], &pk[1], &cache, &session) == 0 && ecount == 62, "arg psv inv ps", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], NULL, &pk[0], &cache, &session) == 0 && ecount == 63, "arg psv null pn", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce_invalid, &pk[0], &cache, &session) == 0 && ecount == 64, "arg psv inv pn", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], NULL, &cache, &session) == 0 && ecount == 65, "arg psv null pk", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk_invalid, &cache, &session) == 0 && ecount == 66, "arg psv inv pk", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk[1], NULL, &session) == 0 && ecount == 67, "arg psv null cache", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk[1], &cache_invalid, &session) == 0 && ecount == 68, "arg psv inv cache", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk[1], &cache, NULL) == 0 && ecount == 69, "arg psv null sess", 0);
        CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &psig[0], &pubnonce[1], &pk[1], &cache, &session_invalid) == 0 && ecount == 70, "arg psv inv sess", 0);

        bad_ps_ptrs[0] = NULL;
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, NULL, &session, psig_ptrs, 1) == 0 && ecount == 71, "arg psa null sig", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, NULL, psig_ptrs, 1) == 0 && ecount == 72, "arg psa null sess", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session_invalid, psig_ptrs, 1) == 0 && ecount == 73, "arg psa inv sess", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, NULL, 1) == 0 && ecount == 74, "arg psa null pss", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, 0) == 0 && ecount == 75, "arg psa n=0", 0);
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, bad_ps_ptrs, 1) == 0 && ecount == 76, "arg psa null elem", 0);
        bad_ps_ptrs[0] = &psig_invalid;
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, bad_ps_ptrs, 1) == 0 && ecount == 77, "arg psa inv elem", 0);
    }

    /* 7. Seeded randomized MuSig2 multi-party signing + EC tweaking rounds. */
    for (i = 0; i < test_count; i++) {
        int n = 2 + (int)bk_testrand_int(3); /* 2, 3, or 4 signers */
        int k;
        unsigned char rsk[4][BK_L], rmsg[32], rtw[BK_L], rextra[32], rsig[2 * BK_L];
        BK_KEYPAIR rkp[4];
        BK_PUBKEY rpk[4], ragg;
        const BK_PUBKEY *rpk_p[4];
        BK_MUSIG_KEYAGG_CACHE rcache;
        BK_MUSIG_SECNONCE rsn[4];
        BK_MUSIG_PUBNONCE rpn[4];
        const BK_MUSIG_PUBNONCE *rpn_p[4];
        BK_MUSIG_AGGNONCE ran;
        BK_MUSIG_SESSION rsess;
        BK_MUSIG_PARTIAL_SIG rps[4];
        const BK_MUSIG_PARTIAL_SIG *rps_p[4];

        bk_testrand_bytes_test(rmsg, 32);
        bk_testrand_bytes_test(rextra, 32);
        test_rand_seckey(rtw);
        for (k = 0; k < n; k++) {
            test_rand_seckey(rsk[k]);
            CHECK_T(BK_FN(keypair_create)(ctx, &rkp[k], rsk[k]) == 1, "rand musig kp", i * 4 + k);
            CHECK_T(BK_FN(keypair_pub)(ctx, &rpk[k], &rkp[k]) == 1, "rand musig pk", i * 4 + k);
            rpk_p[k] = &rpk[k];
            rpn_p[k] = &rpn[k];
            rps_p[k] = &rps[k];
        }
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &ragg, &rcache, rpk_p, (size_t)n) == 1, "rand musig agg", i);
        if (i & 1) {
            CHECK_T(BK_FN(musig_pubkey_ec_tweak_add)(ctx, &ragg, &rcache, rtw) == 1, "rand musig tw", i);
        }
        for (k = 0; k < n; k++) {
            if ((k + i) & 1) {
                unsigned char rsr[BK_L];
                bk_testrand_bytes_test(rsr, BK_L);
                rsr[BK_L - 1] |= 1;
                CHECK_T(BK_FN(musig_nonce_gen)(ctx, &rsn[k], &rpn[k], rsr,
                        (k == 0) ? rsk[k] : NULL, &rpk[k],
                        (i & 2) ? rmsg : NULL, (i & 2) ? &rcache : NULL,
                        (i & 1) ? rextra : NULL) == 1, "rand musig ng", i * 4 + k);
            } else {
                CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &rsn[k], &rpn[k],
                        bk_testrand64(), &rkp[k],
                        (i & 2) ? rmsg : NULL, (i & 2) ? &rcache : NULL,
                        (i & 1) ? rextra : NULL) == 1, "rand musig ngc", i * 4 + k);
            }
        }
        CHECK_T(BK_FN(musig_nonce_agg)(ctx, &ran, rpn_p, (size_t)n) == 1, "rand musig nagg", i);
        CHECK_T(BK_FN(musig_nonce_process)(ctx, &rsess, &ran, rmsg, &rcache) == 1, "rand musig proc", i);
        for (k = 0; k < n; k++) {
            CHECK_T(BK_FN(musig_partial_sign)(ctx, &rps[k], &rsn[k], &rkp[k], &rcache, &rsess) == 1, "rand musig ps", i * 4 + k);
            CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &rps[k], &rpn[k], &rpk[k], &rcache, &rsess) == 1, "rand musig psv", i * 4 + k);
        }
        CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, rsig, &rsess, rps_p, (size_t)n) == 1, "rand musig psa", i);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, rsig, rmsg, 32, &ragg) == 1, "rand musig verify", i);
    }

    /* 7. Nonce-preimage bit-flip sensitivity tests (G-1): flipping any field
     *    in MuSig/nonce (session_secrand, seckey, pk, aggpk, msg32,
     *    extra_input32, and counter) must change the resulting pubnonce; plus
     *    KeyAgg coefficient edge cases (n=1, all-equal, [A,B,A,B]). */
    {
        unsigned char bf_sk[BK_L], bf_sk2[BK_L], bf_sr[BK_L], bf_sr_tmp[BK_L];
        unsigned char bf_msg[32], bf_ex[32];
        unsigned char pn_base_ser[2 * BK_L], pn_alt_ser[2 * BK_L];
        BK_KEYPAIR bf_kp, bf_kp2;
        BK_PUBKEY bf_pk, bf_pk2, bf_agg, bf_agg2;
        const BK_PUBKEY *bf_pks[4];
        BK_MUSIG_KEYAGG_CACHE bf_cache, bf_cache2;
        BK_MUSIG_SECNONCE bf_sn;
        BK_MUSIG_PUBNONCE bf_pn_base, bf_pn_alt;
        size_t pos;

        test_rand_seckey(bf_sk);
        test_rand_seckey(bf_sk2);
        bk_testrand_bytes_test(bf_sr, BK_L);
        bf_sr[0] |= 1;
        bk_testrand_bytes(bf_msg, 32);
        bk_testrand_bytes(bf_ex, 32);
        CHECK_T(BK_FN(keypair_create)(ctx, &bf_kp, bf_sk) == 1, "musig bf kp", 0);
        CHECK_T(BK_FN(keypair_create)(ctx, &bf_kp2, bf_sk2) == 1, "musig bf kp2", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &bf_pk, &bf_kp) == 1, "musig bf pk", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &bf_pk2, &bf_kp2) == 1, "musig bf pk2", 0);
        bf_pks[0] = &bf_pk; bf_pks[1] = &bf_pk2;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &bf_agg, &bf_cache, bf_pks, 2) == 1, "musig bf agg", 0);
        bf_pks[0] = &bf_pk2; bf_pks[1] = &bf_pk;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &bf_agg2, &bf_cache2, bf_pks, 2) == 1, "musig bf agg2", 0);

        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_base, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf base", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_base_ser, &bf_pn_base) == 1, "musig bf base ser", 0);

        /* Flip first, middle, and last byte of session_secrand. */
        for (pos = 0; pos < 3; pos++) {
            size_t idx = (pos == 0) ? 0 : (pos == 1 ? BK_L / 2 : BK_L - 1);
            memcpy(bf_sr_tmp, bf_sr, BK_L);
            bf_sr_tmp[idx] ^= 0x01;
            if (secp256k1_is_zero_array(bf_sr_tmp, BK_L)) bf_sr_tmp[idx] ^= 0x02;
            CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf sr", (int)pos);
            CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                    memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf sr changes pn", (int)pos);
        }
        /* Flip seckey (and NULL vs non-NULL). */
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk2, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf sk2", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf sk changes pn", 0);
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, NULL, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf null sk", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf null sk changes pn", 0);
        /* Change pk. */
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk2, bf_msg, &bf_cache, bf_ex) == 1, "musig bf pk2", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf pk changes pn", 0);
        /* Change aggpk (and NULL vs non-NULL). */
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache2, bf_ex) == 1, "musig bf agg2", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf aggpk changes pn", 0);
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, NULL, bf_ex) == 1, "musig bf null agg", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf null agg changes pn", 0);
        /* Flip msg32 (and NULL vs non-NULL). */
        bf_msg[15] ^= 0x80;
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf msg", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf msg changes pn", 0);
        bf_msg[15] ^= 0x80;
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, NULL, &bf_cache, bf_ex) == 1, "musig bf null msg", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf null msg changes pn", 0);
        /* Flip extra_input32 (and NULL vs non-NULL). */
        bf_ex[31] ^= 0x01;
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache, bf_ex) == 1, "musig bf ex", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf extra changes pn", 0);
        bf_ex[31] ^= 0x01;
        memcpy(bf_sr_tmp, bf_sr, BK_L);
        CHECK_T(BK_FN(musig_nonce_gen)(ctx, &bf_sn, &bf_pn_alt, bf_sr_tmp, bf_sk, &bf_pk, bf_msg, &bf_cache, NULL) == 1, "musig bf null ex", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf null extra changes pn", 0);
        /* Distinct counters in nonce_gen_counter produce distinct pubnonces. */
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &bf_sn, &bf_pn_base, 0, &bf_kp, bf_msg, &bf_cache, bf_ex) == 1, "musig bf cnt0", 0);
        CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &bf_sn, &bf_pn_alt, 1, &bf_kp, bf_msg, &bf_cache, bf_ex) == 1, "musig bf cnt1", 0);
        CHECK_T(BK_FN(musig_pubnonce_serialize)(ctx, pn_base_ser, &bf_pn_base) == 1 &&
                BK_FN(musig_pubnonce_serialize)(ctx, pn_alt_ser, &bf_pn_alt) == 1 &&
                memcmp(pn_base_ser, pn_alt_ser, 2 * BK_L) != 0, "musig bf counter changes pn", 0);

        /* KeyAgg coefficient edge cases: n=1, all-equal [A, A, A], and [A, B, A, B]. */
        bf_pks[0] = &bf_pk;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &bf_agg, &bf_cache, bf_pks, 1) == 1, "musig agg n=1", 0);
        bf_pks[0] = &bf_pk; bf_pks[1] = &bf_pk; bf_pks[2] = &bf_pk;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &bf_agg, &bf_cache, bf_pks, 3) == 1, "musig agg all-equal", 0);
        bf_pks[0] = &bf_pk; bf_pks[1] = &bf_pk2; bf_pks[2] = &bf_pk; bf_pks[3] = &bf_pk2;
        CHECK_T(BK_FN(musig_pubkey_agg)(ctx, &bf_agg, &bf_cache, bf_pks, 4) == 1, "musig agg ABAB", 0);
        /* Verify all-4 signing works for [A, B, A, B] where B is second_pk twice. */
        {
            BK_MUSIG_SECNONCE ab_sn[4];
            BK_MUSIG_PUBNONCE ab_pn[4];
            const BK_MUSIG_PUBNONCE *ab_pn_p[4];
            BK_MUSIG_AGGNONCE ab_an;
            BK_MUSIG_SESSION ab_sess;
            BK_MUSIG_PARTIAL_SIG ab_ps[4];
            const BK_MUSIG_PARTIAL_SIG *ab_ps_p[4];
            unsigned char ab_sig[2 * BK_L];
            int s;
            for (s = 0; s < 4; s++) {
                const BK_KEYPAIR *kp_s = (s & 1) ? &bf_kp2 : &bf_kp;
                CHECK_T(BK_FN(musig_nonce_gen_counter)(ctx, &ab_sn[s], &ab_pn[s], (uint64_t)(100 + s), kp_s, bf_msg, &bf_cache, NULL) == 1, "musig ABAB ng", s);
                ab_pn_p[s] = &ab_pn[s];
                ab_ps_p[s] = &ab_ps[s];
            }
            CHECK_T(BK_FN(musig_nonce_agg)(ctx, &ab_an, ab_pn_p, 4) == 1, "musig ABAB nagg", 0);
            CHECK_T(BK_FN(musig_nonce_process)(ctx, &ab_sess, &ab_an, bf_msg, &bf_cache) == 1, "musig ABAB proc", 0);
            for (s = 0; s < 4; s++) {
                const BK_KEYPAIR *kp_s = (s & 1) ? &bf_kp2 : &bf_kp;
                const BK_PUBKEY *pk_s = (s & 1) ? &bf_pk2 : &bf_pk;
                CHECK_T(BK_FN(musig_partial_sign)(ctx, &ab_ps[s], &ab_sn[s], kp_s, &bf_cache, &ab_sess) == 1, "musig ABAB ps", s);
                CHECK_T(BK_FN(musig_partial_sig_verify)(ctx, &ab_ps[s], &ab_pn[s], pk_s, &bf_cache, &ab_sess) == 1, "musig ABAB psv", s);
            }
            CHECK_T(BK_FN(musig_partial_sig_agg)(ctx, ab_sig, &ab_sess, ab_ps_p, 4) == 1, "musig ABAB psa", 0);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, ab_sig, bf_msg, 32, &bf_agg) == 1, "musig ABAB verify", 0);
        }
    }

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
static int test_ellswift_xdh_raw_x(unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    (void)ell_a; (void)ell_b; (void)data;
    memcpy(output, x, BK_L);
    return 1;
}

static int test_ellswift_xdh_fail(unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    (void)output; (void)x; (void)ell_a; (void)ell_b; (void)data;
    return 0;
}

static void test_ellswift_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk_a[BK_L], sk_b[BK_L], zero[2 * BK_L], maxbuf[2 * BK_L], order[BK_L];
    unsigned char rnd[32], aux[32], prefix64[64];
    unsigned char ell_a[2 * BK_L], ell_b[2 * BK_L], ell_tmp[2 * BK_L];
    unsigned char sec_a[32], sec_b[32], sec_ref[32];
    BK_PUBKEY pk_a, pk_b, pk_dec, pk_invalid;
    int i, j;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);

    memset(zero, 0, sizeof(zero));
    memset(maxbuf, 0xff, sizeof(maxbuf));
    memset(&pk_invalid, 0, sizeof(pk_invalid));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    /* 1. Verify bk_ellswift_p_bytes equals (-1 mod p) + 1 and pin all 3 literal
     *    domain-separation tags against accidental curve-tag drift (M-5/T-02). */
    {
        secp256k1_fe pm1;
        unsigned char p_calc[BK_L];
#if BK_CURVE == 383
        static const char exp_enc_tag[] = "bk383_ellswift_encode";
        static const char exp_cre_tag[] = "bk383_ellswift_create";
        static const char exp_bip_tag[] = "bk383_bip324_ellswift_xonly_ecdh";
#else
        static const char exp_enc_tag[] = "bk511_ellswift_encode";
        static const char exp_cre_tag[] = "bk511_ellswift_create";
        static const char exp_bip_tag[] = "bk511_bip324_ellswift_xonly_ecdh";
#endif
        CHECK_T(sizeof(bk_ellswift_encode_tag) == sizeof(exp_enc_tag) &&
                memcmp(bk_ellswift_encode_tag, exp_enc_tag, sizeof(exp_enc_tag)) == 0, "ellswift encode tag pinned", 0);
        CHECK_T(sizeof(bk_ellswift_create_tag) == sizeof(exp_cre_tag) &&
                memcmp(bk_ellswift_create_tag, exp_cre_tag, sizeof(exp_cre_tag)) == 0, "ellswift create tag pinned", 0);
        CHECK_T(sizeof(bk_ellswift_bip324_tag) == sizeof(exp_bip_tag) &&
                memcmp(bk_ellswift_bip324_tag, exp_bip_tag, sizeof(exp_bip_tag)) == 0, "ellswift bip324 tag pinned", 0);
        secp256k1_fe_set_int(&pm1, 1);
        secp256k1_fe_negate(&pm1, &pm1, 1);
        secp256k1_fe_normalize_var(&pm1);
        secp256k1_fe_get_bytes(p_calc, &pm1);
        for (i = BK_L - 1; i >= 0; i--) {
            p_calc[i]++;
            if (p_calc[i] != 0) break;
        }
        CHECK_T(memcmp(p_calc, bk_ellswift_p_bytes, BK_L) == 0, "ellswift p_bytes exact", 0);
    }

    /* 2. Encode/decode and create/decode round-trips across 256 keys (testing both
     *    y-parities and verifying counted top-bit uniformity on u and t halves, ESP-3). */
    {
        int u_hi_count = 0, t_hi_count = 0;
        int y_even_seen = 0, y_odd_seen = 0;
        for (i = 0; i < 256; i++) {
            unsigned char sk[BK_L], r32[32], ser[BK_L];
            size_t ser_len = sizeof(ser);
            for (j = 0; j < BK_L; j++) {
                sk[j] = (unsigned char)((i + 1) * 43 + j * 17 + 3);
            }
            sk[0] &= 0x3f;
            for (j = 0; j < 32; j++) {
                r32[j] = (unsigned char)((i + 1) * 29 + j * 11 + 5);
            }
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_a, sk) == 1, "ell pk create", i);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, &pk_a, BK_EC_COMPRESSED) == 1, "ell pk ser", i);
            if (ser[0] & 0x80) y_odd_seen = 1; else y_even_seen = 1;

            CHECK_T(BK_FN(ellswift_encode)(ctx, ell_a, &pk_a, r32) == 1, "ell encode", i);
            if (ell_a[0] & 0x80) u_hi_count++;
            if (ell_a[BK_L] & 0x80) t_hi_count++;
            CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, ell_a) == 1, "ell decode", i);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_dec, &pk_a) == 0, "ell encode roundtrip", i);

            if (i < 64) {
                /* Verify t + p lift invariance across 64 keys: flipping t by +-p
                 * decodes to the exact same point (including y-parity). */
                secp256k1_fe t_fe;
                memcpy(ell_tmp, ell_a, 2 * BK_L);
                secp256k1_fe_set_bytes_mod(&t_fe, ell_a + BK_L);
                secp256k1_fe_normalize_var(&t_fe);
                secp256k1_fe_get_bytes(ell_tmp + BK_L, &t_fe);
                CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, ell_tmp) == 1, "ell decode unlifted", i);
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_dec, &pk_a) == 0, "ell unlifted eq", i);
                bk_ellswift_add_p_bytes(ell_tmp + BK_L);
                CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, ell_tmp) == 1, "ell decode lifted", i);
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_dec, &pk_a) == 0, "ell lifted eq", i);

                /* ellswift_create with auxrnd32 = NULL and non-NULL. */
                CHECK_T(BK_FN(ellswift_create)(ctx, ell_b, sk, (i & 1) ? r32 : NULL) == 1, "ell create", i);
                CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, ell_b) == 1, "ell create decode", i);
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_dec, &pk_a) == 0, "ell create roundtrip", i);
            }
        }
        CHECK_T(y_even_seen && y_odd_seen, "ell saw both y parities", 0);
        /* For 256 unbiased Bernoulli(0.5) samples, [88, 168] is +/-5 sigma (~5e-7 false-fail). */
        CHECK_T(u_hi_count >= 88 && u_hi_count <= 168, "ell u top bit unbiased", u_hi_count);
        CHECK_T(t_hi_count >= 88 && t_hi_count <= 168, "ell t top bit unbiased", t_hi_count);
    }

    /* 3. Special-case decoder inputs: u=0, t=0, u=p, t=p, all-ff, and u^3+B+t^2=0. */
    {
        unsigned char cases[5][2 * BK_L];
        secp256k1_ge pge;
        int k;
        memset(cases, 0, sizeof(cases));
        /* case 0: u=0, t=0 */
        /* case 1: u=0, t=1 */
        cases[1][2 * BK_L - 1] = 1;
        /* case 2: u=1, t=0 */
        cases[2][BK_L - 1] = 1;
        /* case 3: u=p, t=p */
        memcpy(cases[3], bk_ellswift_p_bytes, BK_L);
        memcpy(cases[3] + BK_L, bk_ellswift_p_bytes, BK_L);
        /* case 4: all 0xff */
        memset(cases[4], 0xff, 2 * BK_L);
        for (k = 0; k < 5; k++) {
            CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, cases[k]) == 1, "ell special decode", k);
            CHECK_T(secp256k1_pubkey_load(ctx, &pge, &pk_dec) == 1, "ell special load", k);
            CHECK_T(secp256k1_ge_is_valid_var(&pge) == 1, "ell special on curve", k);
        }
        /* Explicit remapping equivalence checks:
         * decode(0, t) == decode(1, t) and decode(u, 0) == decode(u, 1)
         * (with y-parity determined by (t mod p) & 1: note t=0 is even and t=1 is odd,
         * so decode(u, 0) and decode(u, 1) have identical X and opposite Y). */
        for (k = 0; k < 4; k++) {
            unsigned char e0[2 * BK_L], e1[2 * BK_L];
            unsigned char s0[BK_L], s1[BK_L];
            size_t l0 = sizeof(s0), l1 = sizeof(s1);
            BK_PUBKEY p0, p1;

            memset(e0, 0, sizeof(e0));
            memset(e1, 0, sizeof(e1));
            e1[BK_L - 1] = 1; /* u = 1 vs u = 0 */
            e0[2 * BK_L - 1] = (unsigned char)(k + 2);
            e1[2 * BK_L - 1] = (unsigned char)(k + 2);
            if (k & 1) {
                bk_ellswift_add_p_bytes(e0 + BK_L);
                bk_ellswift_add_p_bytes(e1 + BK_L);
            }
            CHECK_T(BK_FN(ellswift_decode)(ctx, &p0, e0) == 1, "ell eq u0", k);
            CHECK_T(BK_FN(ellswift_decode)(ctx, &p1, e1) == 1, "ell eq u1", k);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &p0, &p1) == 0, "ell decode(0,t)==decode(1,t)", k);

            memset(e0, 0, sizeof(e0));
            memset(e1, 0, sizeof(e1));
            e0[BK_L - 1] = (unsigned char)(k + 2);
            e1[BK_L - 1] = (unsigned char)(k + 2);
            if (k & 1) {
                bk_ellswift_add_p_bytes(e0);
                bk_ellswift_add_p_bytes(e1);
            }
            e1[2 * BK_L - 1] = 1; /* t = 1 vs t = 0 */
            CHECK_T(BK_FN(ellswift_decode)(ctx, &p0, e0) == 1, "ell eq t0", k);
            CHECK_T(BK_FN(ellswift_decode)(ctx, &p1, e1) == 1, "ell eq t1", k);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, s0, &l0, &p0, BK_EC_COMPRESSED) == 1, "ell eq t0 ser", k);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, s1, &l1, &p1, BK_EC_COMPRESSED) == 1, "ell eq t1 ser", k);
            CHECK_T((s0[0] & 0x80) == 0 && (s1[0] & 0x80) == 0x80, "ell t=0 even, t=1 odd", k);
            s0[0] &= 0x7f;
            s1[0] &= 0x7f;
            CHECK_T(memcmp(s0, s1, BK_L) == 0, "ell decode(u,0).x==decode(u,1).x", k);
        }
        /* Independent Python-generated decode KATs from bk/tools/gen_moduledata.py
         * (all 3 candidate branches, degenerate u^3+t^2+B=0 with lifted u/t, and 0/0). */
        {
            for (k = 0; k < 5; k++) {
                unsigned char ser[BK_L];
                size_t ser_len = sizeof(ser);
                CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, td_ell_in[k]) == 1, "ell kat decode", k);
                CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, &pk_dec, BK_EC_COMPRESSED) == 1, "ell kat ser", k);
                CHECK_T(memcmp(ser, td_ell_dec[k], BK_L) == 0, "ell kat exact match", k);
            }
        }
        /* Find small u >= 1 with -(u^3 + B) square so u^3 + B + t^2 == 0 triggers t -> 2t. */
        {
            int found = 0;
            for (k = 1; k < 100 && !found; k++) {
                secp256k1_fe u_fe, g_fe, t_fe;
                secp256k1_fe_set_int_unchecked(&u_fe, k);
                secp256k1_fe_sqr(&g_fe, &u_fe);
                secp256k1_fe_mul(&g_fe, &g_fe, &u_fe);
                secp256k1_fe_add_int(&g_fe, SECP256K1_B);
                secp256k1_fe_negate(&g_fe, &g_fe, 2);
                if (secp256k1_fe_sqrt(&t_fe, &g_fe)) {
                    unsigned char deg_ell[2 * BK_L];
                    secp256k1_fe_normalize_var(&u_fe);
                    secp256k1_fe_normalize_var(&t_fe);
                    secp256k1_fe_get_bytes(deg_ell, &u_fe);
                    secp256k1_fe_get_bytes(deg_ell + BK_L, &t_fe);
                    CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, deg_ell) == 1, "ell deg decode", k);
                    CHECK_T(secp256k1_pubkey_load(ctx, &pge, &pk_dec) == 1, "ell deg load", k);
                    CHECK_T(secp256k1_ge_is_valid_var(&pge) == 1, "ell deg on curve", k);
                    found = 1;
                }
            }
            CHECK_T(found == 1, "ell found degenerate u^3+B+t^2=0 case", 0);
        }
    }

    /* 4. Exercise all 8 branches c = 0..7 of bk_ellswift_xswiftec_inv_var:
     *    every successful t must round-trip to x and be distinct across c. */
    {
        int branch_hits[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        secp256k1_fe x = secp256k1_ge_const_g.x;
        for (i = 1; i <= 40; i++) {
            secp256k1_fe u, ts[8];
            int ok[8], c, c2;
            secp256k1_fe_set_int_unchecked(&u, i * 7 + 3);
            for (c = 0; c < 8; c++) {
                ok[c] = bk_ellswift_xswiftec_inv_var(&ts[c], &x, &u, c);
                if (ok[c]) {
                    secp256k1_fe x_dec;
                    branch_hits[c]++;
                    bk_ellswift_xswiftec_var(&x_dec, &u, &ts[c]);
                    CHECK_T(secp256k1_fe_equal(&x_dec, &x) == 1, "ell inv branch roundtrip", c);
                    for (c2 = 0; c2 < c; c2++) {
                        if (ok[c2]) {
                            CHECK_T(secp256k1_fe_equal(&ts[c], &ts[c2]) == 0, "ell inv distinct t", c);
                        }
                    }
                }
            }
        }
        for (i = 0; i < 8; i++) {
            CHECK_T(branch_hits[i] > 0, "ell hit all 8 branches", i);
        }
    }

    /* 5. ellswift_xdh: commutativity, exact BIP324/prefix hash cross-check,
     *    static context, custom hashfp, custom SHA-256 callback, and failures. */
    for (i = 0; i < BK_L; i++) {
        sk_a[i] = (unsigned char)(i * 19 + 5);
        sk_b[i] = (unsigned char)(i * 23 + 9);
    }
    sk_a[0] &= 0x3f;
    sk_b[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        rnd[i] = (unsigned char)(i * 13 + 7);
        aux[i] = (unsigned char)(i * 31 + 11);
    }
    for (i = 0; i < 64; i++) {
        prefix64[i] = (unsigned char)(i * 7 + 3);
    }

    CHECK_T(BK_FN(ellswift_create)(ctx, ell_a, sk_a, aux) == 1, "xdh create a", 0);
    CHECK_T(BK_FN(ellswift_create)(ctx, ell_b, sk_b, rnd) == 1, "xdh create b", 0);

    /* BIP324 hash function: party 0 == party 1 and matches independent TaggedSHA256. */
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "xdh bip324 a", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_b, ell_a, ell_b, sk_b, 1, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "xdh bip324 b", 0);
    CHECK_T(memcmp(sec_a, sec_b, 32) == 0, "xdh bip324 commutative", 0);
    /* Static context works for ellswift_xdh. */
    CHECK_T(BK_FN(ellswift_xdh)(BK_FN(context_static), sec_ref, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "xdh static ctx", 0);
    CHECK_T(memcmp(sec_a, sec_ref, 32) == 0, "xdh static eq", 0);
    /* Swapping ell_a and ell_b changes secret. */
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_ref, ell_b, ell_a, sk_a, 1, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "xdh swap", 0);
    CHECK_T(memcmp(sec_a, sec_ref, 32) != 0, "xdh party order matters", 0);

    /* Cross-check raw shared x-coordinate against ec_pubkey_tweak_mul and tagged_sha256. */
    {
        unsigned char raw_x_a[BK_L], raw_x_b[BK_L], pk_ser[BK_L];
        unsigned char hash_in[5 * BK_L], sec_bip324_ref[32];
        size_t ser_len = sizeof(pk_ser);
        secp256k1_sha256 sha;

        CHECK_T(BK_FN(ellswift_xdh)(ctx, raw_x_a, ell_a, ell_b, sk_a, 0, test_ellswift_xdh_raw_x, NULL) == 1, "xdh raw a", 0);
        CHECK_T(BK_FN(ellswift_xdh)(ctx, raw_x_b, ell_a, ell_b, sk_b, 1, test_ellswift_xdh_raw_x, NULL) == 1, "xdh raw b", 0);
        CHECK_T(memcmp(raw_x_a, raw_x_b, BK_L) == 0, "xdh raw eq", 0);

        CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_b, ell_b) == 1, "xdh dec b", 0);
        CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk_b, sk_a) == 1, "xdh ref mul", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, pk_ser, &ser_len, &pk_b, BK_EC_COMPRESSED) == 1, "xdh ref ser", 0);
        pk_ser[0] &= 0x7f; /* strip y-parity bit to get x-coordinate */
        CHECK_T(memcmp(raw_x_a, pk_ser, BK_L) == 0, "xdh raw x matches pubkey_tweak_mul", 0);

        memcpy(hash_in, ell_a, 2 * BK_L);
        memcpy(hash_in + 2 * BK_L, ell_b, 2 * BK_L);
        memcpy(hash_in + 4 * BK_L, raw_x_a, BK_L);
        CHECK_T(BK_FN(tagged_sha256)(ctx, sec_bip324_ref, bk_ellswift_bip324_tag, sizeof(bk_ellswift_bip324_tag) - 1, hash_in, sizeof(hash_in)) == 1, "xdh ref bip324 hash", 0);
        CHECK_T(memcmp(sec_a, sec_bip324_ref, 32) == 0, "xdh bip324 exact match", 0);

        /* Prefix hash function cross-check. */
        CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_prefix), prefix64) == 1, "xdh prefix a", 0);
        CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_b, ell_a, ell_b, sk_b, 1, BK_FN(ellswift_xdh_hash_function_prefix), prefix64) == 1, "xdh prefix b", 0);
        CHECK_T(memcmp(sec_a, sec_b, 32) == 0, "xdh prefix commutative", 0);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, prefix64, 64);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, hash_in, sizeof(hash_in));
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, sec_ref);
        CHECK_T(memcmp(sec_a, sec_ref, 32) == 0, "xdh prefix exact match", 0);

        /* Direct function pointer calls (without ctx) + independent Python XDH KATs (I-1). */
        CHECK_T(BK_FN(ellswift_xdh_hash_function_bip324)(sec_b, raw_x_a, ell_a, ell_b, NULL) == 1 && memcmp(sec_b, sec_bip324_ref, 32) == 0, "xdh direct bip324", 0);
        CHECK_T(BK_FN(ellswift_xdh_hash_function_prefix)(sec_b, raw_x_a, ell_a, ell_b, prefix64) == 1 && memcmp(sec_b, sec_ref, 32) == 0, "xdh direct prefix", 0);
        CHECK_T(BK_FN(ellswift_xdh_hash_function_prefix)(sec_b, raw_x_a, ell_a, ell_b, NULL) == 0, "xdh prefix null data fails", 0);
        {
            unsigned char kat_raw_x[BK_L], kat_sec[32];
            CHECK_T(BK_FN(ellswift_xdh)(ctx, kat_raw_x, td_ell_xdh_ell_a, td_ell_xdh_ell_b, td_ell_xdh_sk_a, 0, test_ellswift_xdh_raw_x, NULL) == 1, "xdh kat raw_x", 0);
            CHECK_T(memcmp(kat_raw_x, td_ell_xdh_raw_x, BK_L) == 0, "xdh kat raw_x exact", 0);
            CHECK_T(BK_FN(ellswift_xdh)(ctx, kat_sec, td_ell_xdh_ell_a, td_ell_xdh_ell_b, td_ell_xdh_sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "xdh kat bip324", 0);
            CHECK_T(memcmp(kat_sec, td_ell_xdh_bip324, 32) == 0, "xdh kat bip324 exact", 0);
            CHECK_T(BK_FN(ellswift_xdh)(ctx, kat_sec, td_ell_xdh_ell_a, td_ell_xdh_ell_b, td_ell_xdh_sk_a, 0, BK_FN(ellswift_xdh_hash_function_prefix), (void *)td_ell_xdh_prefix64) == 1, "xdh kat prefix", 0);
            CHECK_T(memcmp(kat_sec, td_ell_xdh_prefix, 32) == 0, "xdh kat prefix exact", 0);
        }

        /* Custom SHA-256 compression callback is honored across encode, create, xdh. */
        {
            BK_CONTEXT *ctx_sha = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
            unsigned char ell_sha[2 * BK_L], ell_ref[2 * BK_L], sec_sha[32];
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_a, sk_a) == 1, "ell sha pk setup", 0);
            CHECK_T(BK_FN(ellswift_encode)(ctx, ell_ref, &pk_a, rnd) == 1, "ell sha enc ref", 0);
            BK_FN(context_set_sha256_compression)(ctx_sha, test_sha256_counting_compression);
            test_sha256_count = 0;
            CHECK_T(BK_FN(ellswift_encode)(ctx_sha, ell_sha, &pk_a, rnd) == 1 && test_sha256_count > 0, "ell sha encode", 0);
            CHECK_T(memcmp(ell_sha, ell_ref, 2 * BK_L) == 0, "ell sha encode exact", 0);
            test_sha256_count = 0;
            CHECK_T(BK_FN(ellswift_create)(ctx_sha, ell_sha, sk_a, aux) == 1 && test_sha256_count > 0, "ell sha create", 0);
            CHECK_T(memcmp(ell_sha, ell_a, 2 * BK_L) == 0, "ell sha create exact", 0);
            test_sha256_count = 0;
            CHECK_T(BK_FN(ellswift_xdh)(ctx_sha, sec_sha, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1 && test_sha256_count > 0, "ell sha xdh bip324", 0);
            CHECK_T(memcmp(sec_sha, sec_bip324_ref, 32) == 0, "ell sha xdh bip324 exact", 0);
            test_sha256_count = 0;
            CHECK_T(BK_FN(ellswift_xdh)(ctx_sha, sec_sha, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_prefix), prefix64) == 1 && test_sha256_count > 0, "ell sha xdh prefix", 0);
            CHECK_T(memcmp(sec_sha, sec_ref, 32) == 0, "ell sha xdh prefix exact", 0);
            BK_FN(context_destroy)(ctx_sha);
        }
    }

    /* Failure cases without illegal_callback. */
    ecount = 0;
    memset(ell_tmp, 0xaa, sizeof(ell_tmp));
    CHECK_T(BK_FN(ellswift_create)(ctx, ell_tmp, zero, NULL) == 0 && ecount == 0, "ell create sk=0 fails", 0);
    CHECK_T(memcmp(ell_tmp, zero, sizeof(ell_tmp)) == 0, "ell create sk=0 clears", 0);
    memset(ell_tmp, 0xaa, sizeof(ell_tmp));
    CHECK_T(BK_FN(ellswift_create)(ctx, ell_tmp, order, aux) == 0 && ecount == 0, "ell create sk=n fails", 0);
    CHECK_T(memcmp(ell_tmp, zero, sizeof(ell_tmp)) == 0, "ell create sk=n clears", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, zero, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 0, "xdh sk=0 fails", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, order, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 0, "xdh sk=n fails", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, sk_a, 0, test_ellswift_xdh_fail, NULL) == 0 && ecount == 0, "xdh fail hashfp", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_prefix), NULL) == 0 && ecount == 0, "xdh prefix null data", 0);

    /* Exhaustive ARG_CHECK illegal-callback tests. */
    ecount = 0;
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_a, sk_a) == 1, "ell arg pk setup", 0);
    CHECK_T(BK_FN(ellswift_encode)(ctx, NULL, &pk_a, rnd) == 0 && ecount == 1, "arg enc null ell", 0);
    CHECK_T(BK_FN(ellswift_encode)(ctx, ell_tmp, NULL, rnd) == 0 && ecount == 2, "arg enc null pk", 0);
    CHECK_T(BK_FN(ellswift_encode)(ctx, ell_tmp, &pk_a, NULL) == 0 && ecount == 3, "arg enc null rnd", 0);
    memset(ell_tmp, 0xaa, sizeof(ell_tmp));
    CHECK_T(BK_FN(ellswift_encode)(ctx, ell_tmp, &pk_invalid, rnd) == 0 && ecount == 4, "arg enc inv pk", 0);
    CHECK_T(memcmp(ell_tmp, zero, sizeof(ell_tmp)) == 0, "arg enc inv pk clears ell", 0);

    CHECK_T(BK_FN(ellswift_decode)(ctx, NULL, ell_a) == 0 && ecount == 5, "arg dec null pk", 0);
    CHECK_T(BK_FN(ellswift_decode)(ctx, &pk_dec, NULL) == 0 && ecount == 6, "arg dec null ell", 0);

    CHECK_T(BK_FN(ellswift_create)(&static_copy, ell_tmp, sk_a, NULL) == 0 && ecount == 7, "arg create static", 0);
    CHECK_T(BK_FN(ellswift_create)(ctx, NULL, sk_a, NULL) == 0 && ecount == 8, "arg create null ell", 0);
    CHECK_T(BK_FN(ellswift_create)(ctx, ell_tmp, NULL, NULL) == 0 && ecount == 9, "arg create null sk", 0);

    CHECK_T(BK_FN(ellswift_xdh)(ctx, NULL, ell_a, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 10, "arg xdh null out", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, NULL, ell_b, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 11, "arg xdh null ell_a", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, NULL, sk_a, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 12, "arg xdh null ell_b", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, NULL, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 0 && ecount == 13, "arg xdh null sk", 0);
    CHECK_T(BK_FN(ellswift_xdh)(ctx, sec_a, ell_a, ell_b, sk_a, 0, NULL, NULL) == 0 && ecount == 14, "arg xdh null hashfp", 0);

    /* Seeded randomized ElligatorSwift create / encode / decode / xdh rounds. */
    for (i = 0; i < test_count; i++) {
        unsigned char rska[BK_L], rskb[BK_L], raux[32], rell_a[2 * BK_L], rell_b[2 * BK_L], rell_enc[2 * BK_L];
        unsigned char rsec_a[32], rsec_b[32];
        BK_PUBKEY rpka, rdec1, rdec2;
        test_rand_seckey(rska);
        test_rand_seckey(rskb);
        bk_testrand_bytes_test(raux, 32);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &rpka, rska) == 1, "rand ell pka", i);
        CHECK_T(BK_FN(ellswift_create)(ctx, rell_a, rska, (i & 1) ? raux : NULL) == 1, "rand ell create a", i);
        CHECK_T(BK_FN(ellswift_create)(ctx, rell_b, rskb, raux) == 1, "rand ell create b", i);
        CHECK_T(BK_FN(ellswift_decode)(ctx, &rdec1, rell_a) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &rdec1, &rpka) == 0, "rand ell dec a", i);
        CHECK_T(BK_FN(ellswift_encode)(ctx, rell_enc, &rpka, raux) == 1, "rand ell enc a", i);
        CHECK_T(BK_FN(ellswift_decode)(ctx, &rdec2, rell_enc) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &rdec2, &rpka) == 0, "rand ell enc dec", i);
        CHECK_T(BK_FN(ellswift_xdh)(ctx, rsec_a, rell_a, rell_b, rska, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "rand ell xdh a", i);
        CHECK_T(BK_FN(ellswift_xdh)(ctx, rsec_b, rell_a, rell_b, rskb, 1, BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1, "rand ell xdh b", i);
        CHECK_T(memcmp(rsec_a, rsec_b, 32) == 0, "rand ell xdh eq", i);
    }

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
struct test_sp_label_entry {
    unsigned char label[BK_L];
    unsigned char tweak[BK_L];
};

struct test_sp_label_cache {
    size_t count;
    struct test_sp_label_entry entries[16];
};

static const unsigned char *test_sp_label_lookup(const unsigned char *label_ser, const void *cache_ptr) {
    const struct test_sp_label_cache *cache;
    size_t i;
    if (cache_ptr == NULL) {
        return NULL;
    }
    cache = (const struct test_sp_label_cache *)cache_ptr;
    for (i = 0; i < cache->count; i++) {
        if (memcmp(cache->entries[i].label, label_ser, BK_L) == 0) {
            return cache->entries[i].tweak;
        }
    }
    return NULL;
}

static void test_silentpayments_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char outpoint36[36], zero[BK_L], order[BK_L];
    unsigned char a1[BK_L], a2[BK_L], b_scan[BK_L], b_spend[BK_L], c_scan[BK_L], c_spend[BK_L];
    BK_PUBKEY pk_a1, pk_a2, pk_b_scan, pk_b_spend, pk_c_scan, pk_c_spend, pk_invalid;
    BK_KEYPAIR kp_a1, kp_a2, kp_invalid;
    size_t i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);

    memset(zero, 0, sizeof(zero));
    memset(&pk_invalid, 0, sizeof(pk_invalid));
    memset(&kp_invalid, 0, sizeof(kp_invalid));
    {
        secp256k1_scalar minus_one;
        int idx;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (idx = BK_L - 1; idx >= 0; idx--) {
            order[idx]++;
            if (order[idx] != 0) break;
        }
    }

    for (i = 0; i < 36; i++) {
        outpoint36[i] = (unsigned char)(i * 11 + 3);
    }
    for (i = 0; i < BK_L; i++) {
        a1[i] = (unsigned char)(i * 13 + 5);
        b_scan[i] = (unsigned char)(i * 19 + 11);
        b_spend[i] = (unsigned char)(i * 23 + 13);
        c_scan[i] = (unsigned char)(i * 29 + 17);
        c_spend[i] = (unsigned char)(i * 31 + 19);
    }
    a1[0] &= 0x3f;
    b_scan[0] &= 0x3f;
    b_spend[0] &= 0x3f;
    c_scan[0] &= 0x3f;
    c_spend[0] &= 0x3f;

    /* 1. Independent Python-generated KATs from bk/tools/gen_moduledata.py
     *    (1 seckey + 1 odd-y keypair input, 2 outputs for Bob: k=0 unlabeled +
     *    k=1 labeled with m=1, plus spending verification via bip-bk-schnorr if enabled). */
    {
        BK_SP_LABEL lbl, lbl_parsed;
        BK_PUBKEY pk_b_spend_lbl, gen_outs[2], out_check;
        BK_PUBKEY *gen_out_ptrs[2];
        const BK_PUBKEY *prev_pks[2];
        const BK_PUBKEY *tx_outs[2];
        const BK_KEYPAIR *kp_in[1];
        const unsigned char *sk_in[1];
        BK_SP_RECIPIENT recips[2];
        const BK_SP_RECIPIENT *recip_ptrs[2];
        BK_SP_PREVOUTS_SUMMARY summary;
        BK_SP_FOUND_OUTPUT found[2];
        BK_SP_FOUND_OUTPUT *found_ptrs[2];
        struct test_sp_label_cache cache;
        unsigned char ser[BK_L], lbl_tw[BK_L], lbl_ser[BK_L];
        size_t ser_len = sizeof(ser);
        uint32_t n_found = 0;

        memcpy(a2, td_sp_a2, BK_L);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_a1, a1) == 1, "sp pk a1", 0);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_a2, a2) == 1, "sp pk a2", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, &pk_a2, BK_EC_COMPRESSED) == 1, "sp ser a2", 0);
        CHECK_T((ser[0] & 0x80) == 0x80, "sp a2 has odd y (no negation)", 0);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp_a1, a1) == 1, "sp kp a1", 0);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp_a2, a2) == 1, "sp kp a2", 0);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_b_scan, b_scan) == 1, "sp pk b_scan", 0);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_b_spend, b_spend) == 1, "sp pk b_spend", 0);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_c_scan, c_scan) == 1, "sp pk c_scan", 0);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_c_spend, c_spend) == 1, "sp pk c_spend", 0);

        /* Label m = 1 creation, serialization/parsing, and labeled spend pubkey. */
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lbl_tw, b_scan, 1) == 1, "sp kat lbl create", 0);
        CHECK_T(memcmp(lbl_tw, td_sp_lbl_tw, BK_L) == 0, "sp kat lbl_tw exact", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, lbl_ser, &lbl) == 1, "sp kat lbl ser", 0);
        CHECK_T(memcmp(lbl_ser, td_sp_lbl_ser, BK_L) == 0, "sp kat lbl_ser exact", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_parse)(ctx, &lbl_parsed, lbl_ser) == 1, "sp kat lbl parse", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, ser, &lbl_parsed) == 1, "sp kat lbl reser", 0);
        CHECK_T(memcmp(ser, td_sp_lbl_ser, BK_L) == 0, "sp kat lbl roundtrip", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &pk_b_spend_lbl, &pk_b_spend, &lbl) == 1, "sp kat lbl spend", 0);

        /* Sender creates 2 outputs using seckey a1 + odd-y keypair a2. */
        recips[0].scan_pubkey = pk_b_scan; recips[0].spend_pubkey = pk_b_spend;     recips[0].index = 0;
        recips[1].scan_pubkey = pk_b_scan; recips[1].spend_pubkey = pk_b_spend_lbl; recips[1].index = 1;
        recip_ptrs[0] = &recips[0]; recip_ptrs[1] = &recips[1];
        gen_out_ptrs[0] = &gen_outs[0]; gen_out_ptrs[1] = &gen_outs[1];
        sk_in[0] = a1; kp_in[0] = &kp_a2;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, gen_out_ptrs, recip_ptrs, 2, outpoint36, kp_in, 1, sk_in, 1) == 1, "sp kat send", 0);

        ser_len = sizeof(ser);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, &gen_outs[0], BK_EC_COMPRESSED) == 1, "sp kat ser out0", 0);
        CHECK_T(memcmp(ser, td_sp_out0, BK_L) == 0, "sp kat out0 exact", 0);
        ser_len = sizeof(ser);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, &gen_outs[1], BK_EC_COMPRESSED) == 1, "sp kat ser out1", 0);
        CHECK_T(memcmp(ser, td_sp_out1, BK_L) == 0, "sp kat out1 exact", 0);

        /* Recipient builds prevouts_summary and scans tx_outputs (in reverse order!). */
        prev_pks[0] = &pk_a1; prev_pks[1] = &pk_a2;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &summary, outpoint36, prev_pks, 2) == 1, "sp kat summary", 0);
        cache.count = 1;
        memcpy(cache.entries[0].label, lbl_ser, BK_L);
        memcpy(cache.entries[0].tweak, lbl_tw, BK_L);
        tx_outs[0] = &gen_outs[1];
        tx_outs[1] = &gen_outs[0];
        found_ptrs[0] = &found[0];
        found_ptrs[1] = &found[1];
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, found_ptrs, &n_found, tx_outs, 2, b_scan, &summary, &pk_b_spend, test_sp_label_lookup, &cache) == 1, "sp kat scan", 0);
        CHECK_T(n_found == 2, "sp kat n_found==2", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &found[0].output, &gen_outs[0]) == 0, "sp kat found0 pk", 0);
        CHECK_T(memcmp(found[0].tweak, td_sp_tw0, BK_L) == 0, "sp kat found0 tw exact", 0);
        CHECK_T(found[0].found_with_label == 0, "sp kat found0 unlabeled", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &found[1].output, &gen_outs[1]) == 0, "sp kat found1 pk", 0);
        CHECK_T(memcmp(found[1].tweak, td_sp_tw1, BK_L) == 0, "sp kat found1 tw exact", 0);
        CHECK_T(found[1].found_with_label == 1, "sp kat found1 labeled", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, ser, &found[1].label) == 1, "sp kat found1 lbl ser", 0);
        CHECK_T(memcmp(ser, td_sp_lbl_ser, BK_L) == 0, "sp kat found1 lbl exact", 0);

        /* Verify spending: spend_sk + tweak matches found[i].output and signs valid Schnorr sig. */
        for (i = 0; i < 2; i++) {
            unsigned char full_sk[BK_L];
            memcpy(full_sk, b_spend, BK_L);
            CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, full_sk, found[i].tweak) == 1, "sp spend tweak", i);
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &out_check, full_sk) == 1, "sp spend pk", i);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &out_check, &found[i].output) == 0, "sp spend pk match", i);
#ifdef ENABLE_MODULE_SCHNORRSIG
            {
                BK_KEYPAIR spend_kp;
                unsigned char msg32[32], aux32[32], sig[2 * BK_L];
                size_t j;
                for (j = 0; j < 32; j++) { msg32[j] = (unsigned char)(j + 1); aux32[j] = (unsigned char)(j + 33); }
                CHECK_T(BK_FN(keypair_create)(ctx, &spend_kp, full_sk) == 1, "sp spend kp", i);
                CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, msg32, &spend_kp, aux32) == 1, "sp schnorr sign", i);
                CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &found[i].output) == 1, "sp schnorr verify", i);
            }
#endif
        }

        /* Also verify seckeys-only and keypairs-only produce identical outputs to mixed. */
        {
            BK_PUBKEY outs_sk[2], outs_kp[2];
            BK_PUBKEY *outs_sk_p[2], *outs_kp_p[2];
            const unsigned char *sks_both[2];
            const BK_KEYPAIR *kps_both[2];
            sks_both[0] = a1; sks_both[1] = a2;
            kps_both[0] = &kp_a1; kps_both[1] = &kp_a2;
            outs_sk_p[0] = &outs_sk[0]; outs_sk_p[1] = &outs_sk[1];
            outs_kp_p[0] = &outs_kp[0]; outs_kp_p[1] = &outs_kp[1];
            recip_ptrs[0] = &recips[0]; recip_ptrs[1] = &recips[1];
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, outs_sk_p, recip_ptrs, 2, outpoint36, NULL, 0, sks_both, 2) == 1, "sp send sk only", 0);
            recip_ptrs[0] = &recips[0]; recip_ptrs[1] = &recips[1];
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, outs_kp_p, recip_ptrs, 2, outpoint36, kps_both, 2, NULL, 0) == 1, "sp send kp only", 0);
            for (i = 0; i < 2; i++) {
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &outs_sk[i], &gen_outs[i]) == 0, "sp sk==mixed", i);
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &outs_kp[i], &gen_outs[i]) == 0, "sp kp==mixed", i);
            }
        }

        /* Custom SHA-256 compression callback is honored across all hashing entry points. */
        {
            BK_CONTEXT *ctx_sha = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
            BK_SP_LABEL lbl_sha;
            BK_PUBKEY outs_sha[2];
            BK_PUBKEY *outs_sha_p[2];
            BK_SP_PREVOUTS_SUMMARY sum_sha;
            BK_SP_FOUND_OUTPUT f_sha[2];
            BK_SP_FOUND_OUTPUT *f_sha_p[2];
            unsigned char lbl_tw_sha[BK_L];
            uint32_t nf_sha = 0;

            BK_FN(context_set_sha256_compression)(ctx_sha, test_sha256_counting_compression);
            outs_sha_p[0] = &outs_sha[0]; outs_sha_p[1] = &outs_sha[1];
            f_sha_p[0] = &f_sha[0]; f_sha_p[1] = &f_sha[1];

            test_sha256_count = 0;
            CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx_sha, &lbl_sha, lbl_tw_sha, b_scan, 1) == 1 && test_sha256_count > 0, "sp sha lbl", 0);
            CHECK_T(memcmp(lbl_tw_sha, td_sp_lbl_tw, BK_L) == 0, "sp sha lbl exact", 0);

            test_sha256_count = 0;
            recip_ptrs[0] = &recips[0]; recip_ptrs[1] = &recips[1];
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx_sha, outs_sha_p, recip_ptrs, 2, outpoint36, kp_in, 1, sk_in, 1) == 1 && test_sha256_count > 0, "sp sha send", 0);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &outs_sha[0], &gen_outs[0]) == 0 && BK_FN(ec_pubkey_cmp)(ctx, &outs_sha[1], &gen_outs[1]) == 0, "sp sha send exact", 0);

            test_sha256_count = 0;
            CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx_sha, &sum_sha, outpoint36, prev_pks, 2) == 1 && test_sha256_count > 0, "sp sha sum", 0);

            test_sha256_count = 0;
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx_sha, f_sha_p, &nf_sha, tx_outs, 2, b_scan, &sum_sha, &pk_b_spend, test_sp_label_lookup, &cache) == 1 && test_sha256_count > 0, "sp sha scan", 0);
            CHECK_T(nf_sha == 2 && memcmp(f_sha[0].tweak, td_sp_tw0, BK_L) == 0 && memcmp(f_sha[1].tweak, td_sp_tw1, BK_L) == 0, "sp sha scan exact", 0);
            BK_FN(context_destroy)(ctx_sha);
        }
    }

    /* 2. Recipient ordering invariance: (Carol, Bob, Carol), (Carol, Carol, Bob), (Bob, Carol, Carol). */
    {
        BK_SP_RECIPIENT r0[3], r1[3], r2[3];
        const BK_SP_RECIPIENT *rp0[3], *rp1[3], *rp2[3];
        BK_PUBKEY o0[3], o1[3], o2[3];
        BK_PUBKEY *op0[3], *op1[3], *op2[3];
        const unsigned char *sk1[1];
        sk1[0] = a1;

        r0[0].scan_pubkey = pk_c_scan; r0[0].spend_pubkey = pk_c_spend; r0[0].index = 0;
        r0[1].scan_pubkey = pk_b_scan; r0[1].spend_pubkey = pk_b_spend; r0[1].index = 1;
        r0[2].scan_pubkey = pk_c_scan; r0[2].spend_pubkey = pk_c_spend; r0[2].index = 2;

        r1[0].scan_pubkey = pk_c_scan; r1[0].spend_pubkey = pk_c_spend; r1[0].index = 0;
        r1[1].scan_pubkey = pk_c_scan; r1[1].spend_pubkey = pk_c_spend; r1[1].index = 1;
        r1[2].scan_pubkey = pk_b_scan; r1[2].spend_pubkey = pk_b_spend; r1[2].index = 2;

        r2[0].scan_pubkey = pk_b_scan; r2[0].spend_pubkey = pk_b_spend; r2[0].index = 0;
        r2[1].scan_pubkey = pk_c_scan; r2[1].spend_pubkey = pk_c_spend; r2[1].index = 1;
        r2[2].scan_pubkey = pk_c_scan; r2[2].spend_pubkey = pk_c_spend; r2[2].index = 2;

        for (i = 0; i < 3; i++) {
            rp0[i] = &r0[i]; rp1[i] = &r1[i]; rp2[i] = &r2[i];
            op0[i] = &o0[i]; op1[i] = &o1[i]; op2[i] = &o2[i];
        }
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op0, rp0, 3, outpoint36, NULL, 0, sk1, 1) == 1, "sp perm0", 0);
        for (i = 0; i < 3; i++) {
            CHECK_T(rp0[i] == &r0[i], "sp perm0 restored order", i);
        }
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op1, rp1, 3, outpoint36, NULL, 0, sk1, 1) == 1, "sp perm1", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op2, rp2, 3, outpoint36, NULL, 0, sk1, 1) == 1, "sp perm2", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &o0[0], &o1[0]) == 0 && BK_FN(ec_pubkey_cmp)(ctx, &o0[0], &o2[1]) == 0, "sp perm carol0", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &o0[2], &o1[1]) == 0 && BK_FN(ec_pubkey_cmp)(ctx, &o0[2], &o2[2]) == 0, "sp perm carol1", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &o0[1], &o1[2]) == 0 && BK_FN(ec_pubkey_cmp)(ctx, &o0[1], &o2[0]) == 0, "sp perm bob0", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &o0[0], &o0[2]) != 0, "sp carol0 != carol1", 0);
    }

    /* 3. Batch label scanning (> BK_SP_LABEL_BATCH_SIZE = 8 outputs), change label m=0,
     *    label-precedes-direct-match, and degenerate negation corner cases. */
    {
        BK_SP_LABEL lbl0, lbl7;
        BK_PUBKEY pk_spend_l0, pk_spend_l7, outs3[3], decoys[10];
        BK_PUBKEY *outs3_p[3];
        BK_SP_RECIPIENT rec3[3];
        const BK_SP_RECIPIENT *rec3_p[3];
        const BK_PUBKEY *prev1[1];
        const BK_PUBKEY *tx13[13];
        BK_SP_FOUND_OUTPUT f13[13];
        BK_SP_FOUND_OUTPUT *f13_p[13];
        BK_SP_PREVOUTS_SUMMARY sum1;
        struct test_sp_label_cache cache;
        const unsigned char *sk1[1];
        uint32_t nf = 0;

        sk1[0] = a1;
        prev1[0] = &pk_a1;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum1, outpoint36, prev1, 1) == 1, "sp batch sum", 0);

        cache.count = 2;
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl0, cache.entries[0].tweak, b_scan, 0) == 1, "sp lbl m=0", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, cache.entries[0].label, &lbl0) == 1, "sp lbl0 ser", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl7, cache.entries[1].tweak, b_scan, 7) == 1, "sp lbl m=7", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, cache.entries[1].label, &lbl7) == 1, "sp lbl7 ser", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &pk_spend_l0, &pk_b_spend, &lbl0) == 1, "sp spend l0", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &pk_spend_l7, &pk_b_spend, &lbl7) == 1, "sp spend l7", 0);

        rec3[0].scan_pubkey = pk_b_scan; rec3[0].spend_pubkey = pk_spend_l0; rec3[0].index = 0;
        rec3[1].scan_pubkey = pk_b_scan; rec3[1].spend_pubkey = pk_b_spend;  rec3[1].index = 1;
        rec3[2].scan_pubkey = pk_b_scan; rec3[2].spend_pubkey = pk_spend_l7; rec3[2].index = 2;
        for (i = 0; i < 3; i++) { rec3_p[i] = &rec3[i]; outs3_p[i] = &outs3[i]; }
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, outs3_p, rec3_p, 3, outpoint36, NULL, 0, sk1, 1) == 1, "sp batch send", 0);

        for (i = 0; i < 10; i++) {
            unsigned char dsk[BK_L];
            size_t j;
            for (j = 0; j < BK_L; j++) dsk[j] = (unsigned char)((i + 1) * 41 + j * 5 + 1);
            dsk[0] &= 0x3f;
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &decoys[i], dsk) == 1, "sp decoy", i);
        }
        /* Place labeled hits right at batch-0 fencepost (index 7) and batch-1
         * fencepost (index 8) as well as direct match in final partial batch (index 12). */
        for (i = 0; i < 7; i++) tx13[i] = &decoys[i];
        tx13[7] = &outs3[2];
        tx13[8] = &outs3[0];
        tx13[9] = &decoys[7];
        tx13[10] = &decoys[8];
        tx13[11] = &decoys[9];
        tx13[12] = &outs3[1];
        for (i = 0; i < 13; i++) f13_p[i] = &f13[i];

        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f13_p, &nf, tx13, 13, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &cache) == 1, "sp batch scan", 0);
        CHECK_T(nf == 3, "sp batch found 3", 0);
        CHECK_T(f13[0].found_with_label == 1 && BK_FN(ec_pubkey_cmp)(ctx, &f13[0].output, &outs3[0]) == 0, "sp batch f0", 0);
        CHECK_T(f13[1].found_with_label == 0 && BK_FN(ec_pubkey_cmp)(ctx, &f13[1].output, &outs3[1]) == 0, "sp batch f1", 0);
        CHECK_T(f13[2].found_with_label == 1 && BK_FN(ec_pubkey_cmp)(ctx, &f13[2].output, &outs3[2]) == 0, "sp batch f2", 0);

        /* Vout-order precedence within a pending batch:
         * - {lbl_k0, dir_k0}: pending labeled match at vout 0 MUST be flushed
         *   and selected before accepting the direct match at vout 1.
         * - {dir_k0, lbl_k0}: direct match at vout 0 precedes vout 1 and wins. */
        {
            BK_PUBKEY lbl_k0, dir_k0;
            BK_PUBKEY *o_one[1];
            BK_SP_RECIPIENT r_one;
            const BK_SP_RECIPIENT *rp_one[1];
            const BK_PUBKEY *tx2[2];
            BK_SP_FOUND_OUTPUT f2[2];
            BK_SP_FOUND_OUTPUT *f2_p[2];
            unsigned char fl_ser[BK_L];

            r_one.scan_pubkey = pk_b_scan; r_one.spend_pubkey = pk_spend_l0; r_one.index = 0;
            rp_one[0] = &r_one; o_one[0] = &lbl_k0;
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, o_one, rp_one, 1, outpoint36, NULL, 0, sk1, 1) == 1, "sp prec lbl", 0);
            r_one.spend_pubkey = pk_b_spend;
            rp_one[0] = &r_one; o_one[0] = &dir_k0;
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, o_one, rp_one, 1, outpoint36, NULL, 0, sk1, 1) == 1, "sp prec dir", 0);
            tx2[0] = &lbl_k0; tx2[1] = &dir_k0;
            f2_p[0] = &f2[0]; f2_p[1] = &f2[1];
            nf = 0;
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx2, 2, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &cache) == 1, "sp prec scan", 0);
            CHECK_T(nf == 1 && f2[0].found_with_label == 1, "sp prec found labeled", 0);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &f2[0].output, &lbl_k0) == 0, "sp prec matched lbl_k0", 0);
            CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, fl_ser, &f2[0].label) == 1 && memcmp(fl_ser, cache.entries[0].label, BK_L) == 0, "sp prec lbl eq", 0);

            tx2[0] = &dir_k0; tx2[1] = &lbl_k0;
            nf = 0;
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx2, 2, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &cache) == 1, "sp prec rev scan", 0);
            CHECK_T(nf == 1 && f2[0].found_with_label == 0, "sp prec rev direct wins", 0);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &f2[0].output, &dir_k0) == 0, "sp prec rev matched dir_k0", 0);

            /* Degenerate case A: spend_pubkey == -t_0 * G -> both sender and scanner
             * fail cleanly with ecount == 0 and outputs cleared. */
            {
                unsigned char t0_bytes[BK_L];
                BK_PUBKEY neg_t0_pk, zero_pk, deg_out;
                BK_SP_FOUND_OUTPUT zero_fo;
                const BK_PUBKEY *tx1[1];
                memset(&zero_pk, 0, sizeof(zero_pk));
                memset(&zero_fo, 0, sizeof(zero_fo));
                ecount = 0;
                tx1[0] = &dir_k0;
                CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx1, 1, b_scan, &sum1, &pk_b_spend, NULL, NULL) == 1 && nf == 1, "sp deg get t0", 0);
                memcpy(t0_bytes, f2[0].tweak, BK_L);
                CHECK_T(BK_FN(ec_pubkey_create)(ctx, &neg_t0_pk, t0_bytes) == 1, "sp deg t0*G", 0);
                CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &neg_t0_pk) == 1, "sp deg -t0*G", 0);

                r_one.spend_pubkey = neg_t0_pk;
                rp_one[0] = &r_one; o_one[0] = &deg_out;
                memset(&deg_out, 0xaa, sizeof(deg_out));
                CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, o_one, rp_one, 1, outpoint36, NULL, 0, sk1, 1) == 0 && ecount == 0, "sp deg send fails", 0);
                CHECK_T(memcmp(&deg_out, &zero_pk, sizeof(zero_pk)) == 0, "sp deg send clears out", 0);
                memset(&f2[0], 0xaa, sizeof(f2[0]));
                CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx1, 1, b_scan, &sum1, &neg_t0_pk, NULL, NULL) == 0 && ecount == 0 && nf == 0, "sp deg scan fails", 0);
                CHECK_T(memcmp(&f2[0], &zero_fo, sizeof(zero_fo)) == 0, "sp deg scan clears out", 0);

                /* Degenerate case B: label_tweak == -t_0 -> scan succeeds with all-zero tweak! */
                {
                    struct test_sp_label_cache neg_cache;
                    BK_PUBKEY neg_lbl_pk;
                    size_t slen = BK_L;
                    CHECK_T(BK_FN(ec_seckey_negate)(ctx, t0_bytes) == 1, "sp deg neg t0", 0);
                    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &neg_lbl_pk, t0_bytes) == 1, "sp deg neg lbl pk", 0);
                    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, neg_cache.entries[0].label, &slen, &neg_lbl_pk, BK_EC_COMPRESSED) == 1, "sp deg neg lbl ser", 0);
                    memcpy(neg_cache.entries[0].tweak, t0_bytes, BK_L);
                    neg_cache.count = 1;
                    tx1[0] = &pk_b_spend;
                    nf = 0;
                    CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx1, 1, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &neg_cache) == 1 && ecount == 0, "sp deg zero tw scan", 0);
                    CHECK_T(nf == 1 && f2[0].found_with_label == 1, "sp deg zero tw found", 0);
                    CHECK_T(memcmp(f2[0].tweak, zero, BK_L) == 0, "sp deg zero tw == 0", 0);
                    CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, fl_ser, &f2[0].label) == 1 && memcmp(fl_ser, neg_cache.entries[0].label, BK_L) == 0, "sp deg zero tw lbl", 0);
                    /* Verify spending via ec_seckey_tweak_add works seamlessly even with tweak == 0. */
                    {
                        unsigned char sp_sk[BK_L];
                        BK_PUBKEY sp_pk;
                        memcpy(sp_sk, b_spend, BK_L);
                        CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sp_sk, f2[0].tweak) == 1, "sp deg zero tw spend add", 0);
                        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &sp_pk, sp_sk) == 1, "sp deg zero tw spend pk", 0);
                        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &sp_pk, &f2[0].output) == 0, "sp deg zero tw spend eq", 0);
                    }

                    /* Corrupted label cache tweak (>= n or == 0) must fail loudly (not yield tweak=0). */
                    memcpy(neg_cache.entries[0].tweak, order, BK_L);
                    CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx1, 1, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &neg_cache) == 0 && ecount == 0 && nf == 0, "sp bad cache tw>=n fails", 0);
                    CHECK_T(memcmp(&f2[0], &zero_fo, sizeof(zero_fo)) == 0, "sp bad cache tw>=n clears", 0);
                    memset(neg_cache.entries[0].tweak, 0, BK_L);
                    CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, f2_p, &nf, tx1, 1, b_scan, &sum1, &pk_b_spend, test_sp_label_lookup, &neg_cache) == 0 && ecount == 0 && nf == 0, "sp bad cache tw==0 fails", 0);
                    CHECK_T(memcmp(&f2[0], &zero_fo, sizeof(zero_fo)) == 0, "sp bad cache tw==0 clears", 0);
                }
            }
        }
    }

    /* 4. Per-group recipient limit BK_SP_RECIPIENT_GROUP_LIMIT (2323). */
    {
        const size_t n_groups = 2;
        const size_t total = n_groups * (size_t)BK_SP_RECIPIENT_GROUP_LIMIT;
        BK_SP_RECIPIENT *recs = (BK_SP_RECIPIENT *)malloc(sizeof(*recs) * total);
        const BK_SP_RECIPIENT **rec_ps = (const BK_SP_RECIPIENT **)malloc(sizeof(*rec_ps) * total);
        BK_PUBKEY *outs = (BK_PUBKEY *)malloc(sizeof(*outs) * total);
        BK_PUBKEY **out_ps = (BK_PUBKEY **)malloc(sizeof(*out_ps) * total);
        const unsigned char *sk1[1];
        sk1[0] = a1;
        CHECK_T(recs != NULL && rec_ps != NULL && outs != NULL && out_ps != NULL, "sp limit malloc", 0);

        for (i = 0; i < total; i++) {
            recs[i].scan_pubkey = pk_b_scan;
            recs[i].spend_pubkey = pk_b_spend;
            recs[i].index = i;
            rec_ps[i] = &recs[i];
            out_ps[i] = &outs[i];
        }
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, out_ps, rec_ps, BK_SP_RECIPIENT_GROUP_LIMIT, outpoint36, NULL, 0, sk1, 1) == 1, "sp limit exact", 0);
        for (i = 0; i < (size_t)BK_SP_RECIPIENT_GROUP_LIMIT + 1; i++) rec_ps[i] = &recs[i];
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, out_ps, rec_ps, BK_SP_RECIPIENT_GROUP_LIMIT + 1, outpoint36, NULL, 0, sk1, 1) == 0, "sp limit +1 fails", 0);
        /* Outputs must be cleared when sender fails partway through. */
        for (i = 0; i < (size_t)BK_SP_RECIPIENT_GROUP_LIMIT + 1; i++) {
            CHECK_T(memcmp(&outs[i], &pk_invalid, sizeof(pk_invalid)) == 0, "sp limit fail clears out", i);
        }

        for (i = 0; i < total; i++) {
            recs[i].scan_pubkey = (i < (size_t)BK_SP_RECIPIENT_GROUP_LIMIT) ? pk_b_scan : pk_c_scan;
            rec_ps[i] = &recs[i];
        }
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, out_ps, rec_ps, total, outpoint36, NULL, 0, sk1, 1) == 1, "sp 2 groups exact", 0);
        for (i = 0; i < total; i++) rec_ps[i] = &recs[i];
        recs[BK_SP_RECIPIENT_GROUP_LIMIT].scan_pubkey = pk_b_scan;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, out_ps, rec_ps, total, outpoint36, NULL, 0, sk1, 1) == 0, "sp 2 groups overflow fails", 0);
        for (i = 0; i < total; i++) {
            CHECK_T(rec_ps[i] == &recs[i], "sp 2 groups fail restored order", i);
            CHECK_T(memcmp(&outs[i], &pk_invalid, sizeof(pk_invalid)) == 0, "sp 2 groups fail clears out", i);
        }

        free(out_ps);
        free(outs);
        free(rec_ps);
        free(recs);
    }

    /* 5. Failure cases and exhaustive ARG_CHECK illegal-callback tests. */
    {
        BK_SP_RECIPIENT r[2];
        const BK_SP_RECIPIENT *rp[2];
        BK_PUBKEY o[2], neg_a1_pk, ls;
        BK_PUBKEY *op[2];
        const BK_PUBKEY *prev_pks[2];
        const BK_PUBKEY *tx_outs[1];
        const unsigned char *sks[2];
        const BK_KEYPAIR *kps[1];
        unsigned char neg_a1[BK_L], lt[BK_L], lbl_ser[BK_L];
        BK_SP_LABEL lbl, lbl_inv;
        BK_SP_PREVOUTS_SUMMARY sum, sum_bad;
        BK_SP_FOUND_OUTPUT f;
        BK_SP_FOUND_OUTPUT *fp[1];
        uint32_t nf = 0;

        memset(&lbl_inv, 0, sizeof(lbl_inv));
        r[0].scan_pubkey = pk_b_scan; r[0].spend_pubkey = pk_b_spend; r[0].index = 0;
        r[1].scan_pubkey = pk_c_scan; r[1].spend_pubkey = pk_c_spend; r[1].index = 1;
        rp[0] = &r[0]; rp[1] = &r[1];
        op[0] = &o[0]; op[1] = &o[1];
        sks[0] = a1;
        kps[0] = &kp_a1;
        prev_pks[0] = &pk_a1;
        tx_outs[0] = &pk_b_spend;
        fp[0] = &f;

        ecount = 0;
        sks[0] = zero;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 0, "sp send sk=0", 0);
        sks[0] = order;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 0, "sp send sk=n", 0);
        memcpy(neg_a1, a1, BK_L);
        CHECK_T(BK_FN(ec_seckey_negate)(ctx, neg_a1) == 1, "sp neg a1", 0);
        sks[0] = a1; sks[1] = neg_a1;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 2) == 0 && ecount == 0, "sp send sum=0", 0);
        /* Mixed [valid, invalid] seckeys and [valid, invalid] prevout pubkeys must fail and clear outputs (K-2). */
        sks[0] = a1; sks[1] = zero;
        memset(o, 0xaa, sizeof(o));
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 2) == 0 && ecount == 0, "sp send mixed valid+zero sk", 0);
        CHECK_T(memcmp(&o[0], &pk_invalid, sizeof(pk_invalid)) == 0 && memcmp(&o[1], &pk_invalid, sizeof(pk_invalid)) == 0, "sp send mixed clears outs", 0);
        sks[0] = a1; sks[1] = order;
        memset(o, 0xaa, sizeof(o));
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 2) == 0 && ecount == 0, "sp send mixed valid+order sk", 0);
        CHECK_T(memcmp(&o[0], &pk_invalid, sizeof(pk_invalid)) == 0 && memcmp(&o[1], &pk_invalid, sizeof(pk_invalid)) == 0, "sp send mixed order clears outs", 0);
        sks[0] = a1;

        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lt, zero, 1) == 0 && ecount == 0, "sp lbl sk=0", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lt, order, 1) == 0 && ecount == 0, "sp lbl sk=n", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_parse)(ctx, &lbl, zero) == 0 && ecount == 0, "sp lbl parse 0", 0);
        {
            BK_PUBKEY neg_spend = pk_b_spend;
            BK_SP_LABEL neg_lbl;
            size_t slen = BK_L;
            CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &neg_spend) == 1, "sp neg spend", 0);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, lbl_ser, &slen, &neg_spend, BK_EC_COMPRESSED) == 1, "sp neg spend ser", 0);
            CHECK_T(BK_FN(silentpayments_recipient_label_parse)(ctx, &neg_lbl, lbl_ser) == 1, "sp neg spend parse", 0);
            CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, &pk_b_spend, &neg_lbl) == 0 && ecount == 0, "sp lbl spend sum=inf", 0);
        }

        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint36, prev_pks, 1) == 1, "sp sum valid", 0);
        neg_a1_pk = pk_a1;
        CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &neg_a1_pk) == 1, "sp neg a1 pk", 0);
        prev_pks[0] = &pk_a1; prev_pks[1] = &neg_a1_pk;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint36, prev_pks, 2) == 0 && ecount == 0, "sp sum inf fails", 0);
        prev_pks[0] = &pk_a1;

        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lt, b_scan, 1) == 1, "sp arg lbl setup", 0);

        ecount = 0;
        /* Zeroed prevouts_summary (from failed create) returns 0 without illegal_callback. */
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 0, "arg scan inv sum", 0);
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint36, prev_pks, 1) == 1, "sp arg sum restore", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, zero, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 0, "sp scan sk=0", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, order, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 0, "sp scan sk=n", 0);

        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(&static_copy, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 1, "arg send static", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, NULL, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 2, "arg send null outs", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, NULL, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 3, "arg send null recs", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 0, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 4, "arg send n_rec=0", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, NULL, NULL, 0, sks, 1) == 0 && ecount == 5, "arg send null op", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, NULL, 0) == 0 && ecount == 6, "arg send no keys", 0);
        /* Non-NULL empty key arrays are valid (upstream 89e3a70). */
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 0, sks, 1) == 1 && ecount == 6, "arg send kp non-null n=0 ok", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 1, sks, 0) == 1 && ecount == 6, "arg send sk non-null n=0 ok", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 0, sks, 0) == 0 && ecount == 7, "arg send both non-null n=0", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 1, sks, 1) == 0 && ecount == 8, "arg send null kp n=1", 0);
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 1, NULL, 1) == 0 && ecount == 9, "arg send null sk n=1", 0);
        kps[0] = NULL;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 1, NULL, 0) == 0 && ecount == 10, "arg send kp elem null", 0);
        kps[0] = &kp_invalid;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, kps, 1, NULL, 0) == 0 && ecount == 11, "arg send kp inv", 0);
        kps[0] = &kp_a1;
        sks[0] = NULL;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 12, "arg send sk elem null", 0);
        sks[0] = a1;
        op[1] = NULL;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 13, "arg send out elem null", 0);
        op[1] = &o[1];
        rp[1] = NULL;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 14, "arg send rec elem null", 0);
        rp[1] = &r[1];
        r[1].index = 0;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 15, "arg send bad index", 0);
        r[1].index = 1;
        r[1].spend_pubkey = pk_invalid;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 16, "arg send inv spend", 0);
        r[1].spend_pubkey = pk_c_spend;
        r[1].scan_pubkey = pk_invalid;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, op, rp, 2, outpoint36, NULL, 0, sks, 1) == 0 && ecount == 17, "arg send inv scan", 0);
        r[1].scan_pubkey = pk_c_scan;

        CHECK_T(BK_FN(silentpayments_recipient_label_parse)(ctx, NULL, lbl_ser) == 0 && ecount == 18, "arg lp null lbl", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_parse)(ctx, &lbl, NULL) == 0 && ecount == 19, "arg lp null in", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, NULL, &lbl) == 0 && ecount == 20, "arg ls null out", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, lbl_ser, NULL) == 0 && ecount == 21, "arg ls null lbl", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, lbl_ser, &lbl_inv) == 0 && ecount == 22, "arg ls inv lbl", 0);
        /* Off-curve tampered label triggers ARG_CHECK. */
        {
            BK_SP_LABEL lbl_off = lbl;
            lbl_off.data[4] ^= 1;
            CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, lbl_ser, &lbl_off) == 0 && ecount == 23, "arg ls off-curve lbl", 0);
            CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, &pk_b_spend, &lbl_off) == 0 && ecount == 24, "arg clsp off-curve lbl", 0);
        }
        memset(lt, 0xaa, BK_L);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(&static_copy, &lbl, lt, b_scan, 1) == 0 && ecount == 25, "arg lc static", 0);
        CHECK_T(memcmp(lt, zero, BK_L) == 0, "arg lc static clears lt", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, NULL, lt, b_scan, 1) == 0 && ecount == 26, "arg lc null lbl", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, NULL, b_scan, 1) == 0 && ecount == 27, "arg lc null lt", 0);
        memset(lt, 0xaa, BK_L);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lt, NULL, 1) == 0 && ecount == 28, "arg lc null sk", 0);
        CHECK_T(memcmp(lt, zero, BK_L) == 0, "arg lc null sk clears lt", 0);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &lbl, lt, b_scan, 1) == 1, "sp arg lbl recreate", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, NULL, &pk_b_spend, &lbl) == 0 && ecount == 29, "arg clsp null out", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, NULL, &lbl) == 0 && ecount == 30, "arg clsp null spend", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, &pk_b_spend, NULL) == 0 && ecount == 31, "arg clsp null lbl", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, &pk_invalid, &lbl) == 0 && ecount == 32, "arg clsp inv spend", 0);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &ls, &pk_b_spend, &lbl_inv) == 0 && ecount == 33, "arg clsp inv lbl", 0);

        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, NULL, outpoint36, prev_pks, 1) == 0 && ecount == 34, "arg ps null sum", 0);
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, NULL, prev_pks, 1) == 0 && ecount == 35, "arg ps null op", 0);
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, NULL, 1) == 0 && ecount == 36, "arg ps null pks", 0);
        /* Empty prevout pubkeys returns 0 without triggering illegal_callback (upstream d7821f4). */
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, prev_pks, 0) == 0 && ecount == 36, "ps n=0 non-null returns 0", 0);
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, NULL, 0) == 0 && ecount == 36, "ps n=0 null returns 0", 0);
        prev_pks[0] = NULL;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, prev_pks, 1) == 0 && ecount == 37, "arg ps elem null", 0);
        prev_pks[0] = &pk_invalid;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, prev_pks, 1) == 0 && ecount == 38, "arg ps elem inv", 0);
        /* Mixed [valid, invalid] prevout pubkeys triggers ARG_CHECK and clears summary (K-2). */
        {
            BK_SP_PREVOUTS_SUMMARY sum_zero;
            memset(&sum_zero, 0, sizeof(sum_zero));
            memset(&sum_bad, 0xaa, sizeof(sum_bad));
            prev_pks[0] = &pk_a1; prev_pks[1] = &pk_invalid;
            CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum_bad, outpoint36, prev_pks, 2) == 0 && ecount == 39, "arg ps mixed valid+inv", 0);
            CHECK_T(memcmp(&sum_bad, &sum_zero, sizeof(sum_zero)) == 0, "arg ps mixed clears sum", 0);
        }
        prev_pks[0] = &pk_a1;

        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, NULL, &nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 40, "arg sc null found", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, NULL, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 41, "arg sc null nfound", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, NULL, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 42, "arg sc null txo", 0);
        /* Empty tx_outputs returns 0 without aborting (even with NULL arrays; upstream d7821f4, e7bb011). */
        nf = 7;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 0, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && nf == 0 && ecount == 42, "sc n=0 non-null returns 0", 0);
        nf = 7;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, NULL, &nf, NULL, 0, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && nf == 0 && ecount == 42, "sc n=0 null returns 0", 0);
        fp[0] = NULL;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 43, "arg sc fp elem null", 0);
        fp[0] = &f;
        tx_outs[0] = NULL;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 44, "arg sc txo elem null", 0);
        /* Verify ALL found_outputs slots are zeroed even when tx_outputs[0] is invalid. */
        {
            const BK_PUBKEY *tx_two[2];
            BK_SP_FOUND_OUTPUT f_two[2], f_zero;
            BK_SP_FOUND_OUTPUT *fp_two[2];
            memset(&f_zero, 0, sizeof(f_zero));
            memset(f_two, 0xaa, sizeof(f_two));
            tx_two[0] = &pk_invalid; tx_two[1] = &pk_b_spend;
            fp_two[0] = &f_two[0];   fp_two[1] = &f_two[1];
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp_two, &nf, tx_two, 2, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 45, "arg sc txo elem inv", 0);
            CHECK_T(memcmp(&f_two[0], &f_zero, sizeof(f_zero)) == 0 && memcmp(&f_two[1], &f_zero, sizeof(f_zero)) == 0, "arg sc txo inv clears all", 0);
        }
        tx_outs[0] = &pk_b_spend;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, NULL, &sum, &pk_b_spend, NULL, NULL) == 0 && ecount == 46, "arg sc null sk", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, NULL, &pk_b_spend, NULL, NULL) == 0 && ecount == 47, "arg sc null sum", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, NULL, NULL, NULL) == 0 && ecount == 48, "arg sc null spend", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, &pk_invalid, NULL, NULL) == 0 && ecount == 49, "arg sc inv spend", 0);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, &sum) == 0 && ecount == 50, "arg sc ctx w/o fn", 0);
        /* Corrupted/tampered prevouts_summary bytes return 0 cleanly without invoking illegal_callback. */
        sum_bad = sum; sum_bad.data[0] ^= 0xff;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc bad magic returns 0", 0);
        sum_bad = sum; sum_bad.data[4] = 1;
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc bad reserved returns 0", 0);
        sum_bad = sum; memset(&sum_bad.data[5], 0, 2 * BK_L);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc zero sum pk returns 0", 0);
        sum_bad = sum; sum_bad.data[5] ^= 1; /* perturb stored point off-curve */
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc off-curve sum pk returns 0", 0);
        sum_bad = sum; memset(&sum_bad.data[5 + 2 * BK_L], 0, BK_L);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc zero inhash returns 0", 0);
        /* Non-canonical coordinates (>= p or top bit set) must return 0 without VERIFY abort. */
        sum_bad = sum; memset(&sum_bad.data[5], 0xff, 2 * BK_L);
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc 0xff sum pk returns 0", 0);
        {
            secp256k1_ge_storage s_orig, s_tamper;
            secp256k1_ge pt_small;
            secp256k1_fe fx;
            int k;
            memcpy(&s_orig, &sum.data[5], sizeof(s_orig));
            s_tamper = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
            s_tamper.x.n[BK_FE_WORDS - 1] |= ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1)));
#else
            s_tamper.x.n[BK_FE_WORDS - 1] |= ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1)));
#endif
            sum_bad = sum; memcpy(&sum_bad.data[5], &s_tamper, sizeof(s_tamper));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc x|2^K sum pk returns 0", 0);

            s_tamper = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
            s_tamper.y.n[BK_FE_WORDS - 1] |= ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1)));
#else
            s_tamper.y.n[BK_FE_WORDS - 1] |= ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1)));
#endif
            sum_bad = sum; memcpy(&sum_bad.data[5], &s_tamper, sizeof(s_tamper));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc y|2^K sum pk returns 0", 0);

            /* Construct a real on-curve point with x < BK_FE_C, then store x + p < 2^K. */
            for (k = 1; k < 64; k++) {
                secp256k1_fe_set_int_unchecked(&fx, k);
                if (secp256k1_ge_set_xo_var(&pt_small, &fx, 0)) {
                    secp256k1_fe_normalize_var(&pt_small.x);
                    secp256k1_fe_normalize_var(&pt_small.y);
                    break;
                }
            }
            CHECK_T(k < 64, "sp small-x point found", 0);
            secp256k1_ge_to_storage(&s_tamper, &pt_small);
            {
                unsigned int small_x = (unsigned int)s_tamper.x.n[0];
#if defined(SECP256K1_WIDEMUL_INT64)
                for (k = 0; k < BK_FE_WORDS - 1; k++) s_tamper.x.n[k] = 0xffffffffUL;
                s_tamper.x.n[BK_FE_WORDS - 1] = ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1))) - 1;
                s_tamper.x.n[0] -= (uint32_t)(BK_FE_C - 1 - small_x);
#else
                for (k = 0; k < BK_FE_WORDS - 1; k++) s_tamper.x.n[k] = UINT64_MAX;
                s_tamper.x.n[BK_FE_WORDS - 1] = ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1))) - 1;
                s_tamper.x.n[0] -= (uint64_t)(BK_FE_C - 1 - small_x);
#endif
            }
            sum_bad = sum; memcpy(&sum_bad.data[5], &s_tamper, sizeof(s_tamper));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc x+p alias sum pk returns 0", 0);

            /* Also test non-canonical y == p and y == p + 1 (< 2^K). */
            s_tamper = s_orig;
#if defined(SECP256K1_WIDEMUL_INT64)
            for (k = 0; k < BK_FE_WORDS - 1; k++) s_tamper.y.n[k] = 0xffffffffUL;
            s_tamper.y.n[BK_FE_WORDS - 1] = ((uint32_t)1 << (BK_FE_K - 32 * (BK_FE_WORDS - 1))) - 1;
            s_tamper.y.n[0] -= (uint32_t)(BK_FE_C - 1);
#else
            for (k = 0; k < BK_FE_WORDS - 1; k++) s_tamper.y.n[k] = UINT64_MAX;
            s_tamper.y.n[BK_FE_WORDS - 1] = ((uint64_t)1 << (BK_FE_K - 64 * (BK_FE_WORDS - 1))) - 1;
            s_tamper.y.n[0] -= (uint64_t)(BK_FE_C - 1);
#endif
            sum_bad = sum; memcpy(&sum_bad.data[5], &s_tamper, sizeof(s_tamper));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc y==p sum pk returns 0", 0);
            s_tamper.y.n[0] += 1;
            sum_bad = sum; memcpy(&sum_bad.data[5], &s_tamper, sizeof(s_tamper));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, fp, &nf, tx_outs, 1, b_scan, &sum_bad, &pk_b_spend, NULL, NULL) == 0 && ecount == 50, "sc y==p+1 sum pk returns 0", 0);
        }

        /* Deterministic zero-hash tests for the negligible-probability (< 2^-190)
         * hash-to-scalar failure cleanup paths via a local mock SHA-256 context. */
        {
            BK_CONTEXT *ctx_mock = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
            BK_PUBKEY m_out[1];
            BK_PUBKEY *m_out_p[1];
            BK_SP_PREVOUTS_SUMMARY m_sum;
            BK_SP_LABEL m_lbl;
            BK_SP_FOUND_OUTPUT m_f, m_f_zero;
            BK_SP_FOUND_OUTPUT *m_fp[1];
            unsigned char m_lt[BK_L];
            uint32_t m_nf = 99;

            memset(&m_f_zero, 0, sizeof(m_f_zero));
            m_out_p[0] = &m_out[0];
            m_fp[0] = &m_f;
            ctx_mock->hash_ctx.fn_sha256_compression = test_sha256_zero_compression;

            /* 1) label_create rejects zero hash_wide output. */
            CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx_mock, &m_lbl, m_lt, b_scan, 1) == 0, "sp mock zero label fails", 0);
            /* 2) prevouts_summary_create rejects zero input_hash. */
            CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx_mock, &m_sum, outpoint36, prev_pks, 1) == 0, "sp mock zero summary fails", 0);
            /* 3) sender_create_outputs rejects zero input_hash cleanly. */
            memset(&m_out[0], 0xaa, sizeof(m_out[0]));
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx_mock, m_out_p, rp, 1, outpoint36, NULL, 0, sks, 1) == 0, "sp mock zero send inhash fails", 0);
            CHECK_T(memcmp(&m_out[0], &pk_invalid, sizeof(pk_invalid)) == 0, "sp mock zero send clears out", 0);
            /* 4) sender_create_outputs rejects zero output tweak t_k (passes inhash via skip counter). */
            test_sha256_zero_skip = 8; /* allow input_hash (2 tagged hashes = 8 blocks), zero SharedSecret */
            ctx_mock->hash_ctx.fn_sha256_compression = test_sha256_delayed_zero_compression;
            memset(&m_out[0], 0xaa, sizeof(m_out[0]));
            CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx_mock, m_out_p, rp, 1, outpoint36, NULL, 0, sks, 1) == 0, "sp mock zero send tk fails", 0);
            CHECK_T(memcmp(&m_out[0], &pk_invalid, sizeof(pk_invalid)) == 0, "sp mock zero send tk clears out", 0);
            /* 5) scan_outputs rejects zero output tweak t_k cleanly and zeroes found_outputs. */
            ctx_mock->hash_ctx.fn_sha256_compression = test_sha256_zero_compression;
            memset(&m_f, 0xaa, sizeof(m_f));
            CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx_mock, m_fp, &m_nf, tx_outs, 1, b_scan, &sum, &pk_b_spend, NULL, NULL) == 0 && m_nf == 0, "sp mock zero scan tk fails", 0);
            CHECK_T(memcmp(&m_f, &m_f_zero, sizeof(m_f_zero)) == 0, "sp mock zero scan clears out", 0);

            BK_FN(context_destroy)(ctx_mock);
        }
    }

    /* 6. Seeded randomized Silent Payments sender + scanner + label + spend rounds. */
    for (i = 0; i < (size_t)test_count; i++) {
        unsigned char r_a[BK_L], r_bscan[BK_L], r_bspend[BK_L], r_op[36], r_lt[BK_L], r_lser[BK_L];
        BK_PUBKEY r_pka, r_pkscan, r_pkspend, r_pkspend_lbl, r_outs[2], r_check;
        BK_PUBKEY *r_out_p[2];
        const BK_PUBKEY *r_prev[1], *r_tx[2];
        const unsigned char *r_sks[1];
        BK_SP_RECIPIENT r_rec[2];
        const BK_SP_RECIPIENT *r_rec_p[2];
        BK_SP_LABEL r_lbl;
        BK_SP_PREVOUTS_SUMMARY r_sum;
        BK_SP_FOUND_OUTPUT r_found[2];
        BK_SP_FOUND_OUTPUT *r_found_p[2];
        struct test_sp_label_cache r_cache;
        uint32_t r_nf = 0, m_val = (uint32_t)bk_testrand_int(1000);
        int j;

        test_rand_seckey(r_a);
        test_rand_seckey(r_bscan);
        test_rand_seckey(r_bspend);
        bk_testrand_bytes_test(r_op, 36);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &r_pka, r_a) == 1, "rand sp pka", i);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &r_pkscan, r_bscan) == 1, "rand sp pkscan", i);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &r_pkspend, r_bspend) == 1, "rand sp pkspend", i);
        CHECK_T(BK_FN(silentpayments_recipient_label_create)(ctx, &r_lbl, r_lt, r_bscan, m_val) == 1, "rand sp lbl", i);
        CHECK_T(BK_FN(silentpayments_recipient_label_serialize)(ctx, r_lser, &r_lbl) == 1, "rand sp lser", i);
        CHECK_T(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &r_pkspend_lbl, &r_pkspend, &r_lbl) == 1, "rand sp lspend", i);

        r_rec[0].scan_pubkey = r_pkscan; r_rec[0].spend_pubkey = r_pkspend;     r_rec[0].index = 0;
        r_rec[1].scan_pubkey = r_pkscan; r_rec[1].spend_pubkey = r_pkspend_lbl; r_rec[1].index = 1;
        r_rec_p[0] = &r_rec[0]; r_rec_p[1] = &r_rec[1];
        r_out_p[0] = &r_outs[0]; r_out_p[1] = &r_outs[1];
        r_sks[0] = r_a;
        CHECK_T(BK_FN(silentpayments_sender_create_outputs)(ctx, r_out_p, r_rec_p, 2, r_op, NULL, 0, r_sks, 1) == 1, "rand sp send", i);

        r_prev[0] = &r_pka;
        CHECK_T(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &r_sum, r_op, r_prev, 1) == 1, "rand sp sum", i);
        r_cache.count = 1;
        memcpy(r_cache.entries[0].label, r_lser, BK_L);
        memcpy(r_cache.entries[0].tweak, r_lt, BK_L);
        r_tx[0] = &r_outs[1]; r_tx[1] = &r_outs[0];
        r_found_p[0] = &r_found[0]; r_found_p[1] = &r_found[1];
        CHECK_T(BK_FN(silentpayments_recipient_scan_outputs)(ctx, r_found_p, &r_nf, r_tx, 2, r_bscan, &r_sum, &r_pkspend, test_sp_label_lookup, &r_cache) == 1 && r_nf == 2, "rand sp scan", i);
        for (j = 0; j < 2; j++) {
            unsigned char sp_sk[BK_L];
            memcpy(sp_sk, r_bspend, BK_L);
            CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sp_sk, r_found[j].tweak) == 1, "rand sp spend tw", i * 2 + (size_t)j);
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &r_check, sp_sk) == 1, "rand sp spend pk", i * 2 + (size_t)j);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &r_check, &r_found[j].output) == 0, "rand sp spend eq", i * 2 + (size_t)j);
        }
    }

    BK_FN(context_destroy)(ctx);
}
#endif

/* Convert 3-word signed two's-complement integer to secp256k1_scalar
 * (secp256k1_scalar stores BK_SC_WORDS uint64_t limbs in both 64- and 32-bit builds). */
static void test_si3_to_scalar(secp256k1_scalar *r, const uint64_t x[3]) {
    int is_neg = (int)(x[2] >> 63);
    uint64_t carry = 1;
    int i;
    memset(r, 0, sizeof(*r));
    if (is_neg) {
        for (i = 0; i < 3; i++) {
            uint64_t v = ~x[i] + carry;
            carry = (v < carry) ? 1 : 0;
            r->d[i] = v;
        }
        secp256k1_scalar_negate(r, r);
    } else {
        for (i = 0; i < 3; i++) r->d[i] = x[i];
    }
}

static void test_glv_hgcd_stress(void) {
    static const uint64_t lam_w[BK_SC_WORDS] = BK_SC_LAMBDA;
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(BK_FN(context_static));
    secp256k1_scalar lam;
    unsigned char state[32];
    int i, w, hgcd_ok = 0;

    for (w = 0; w < BK_SC_WORDS; w++) lam.d[w] = lam_w[w];
    memset(state, 0x5a, sizeof(state));

    for (i = 0; i < 512; i++) {
        secp256k1_sha256 sha;
        unsigned char buf[BK_L];
        secp256k1_scalar k, r1, r2, check_k;
        uint64_t ma[BK_SC_HALF_WORDS], mb[BK_SC_HALF_WORDS];
        int sa = 0, sb = 0;
        uint64_t v1[3], v2[3], u1[3], u2[3];
        secp256k1_scalar v_sc;
        int half_top_bits = BK_SC_HALF_BITS - 64 * (BK_SC_HALF_WORDS - 1);

        /* Deterministic pseudo-random scalar from SHA-256 stream. */
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hash_ctx, &sha, state, sizeof(state));
        secp256k1_sha256_finalize(hash_ctx, &sha, state);
        memcpy(buf, state, 32);
#if BK_L > 32
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hash_ctx, &sha, state, sizeof(state));
        secp256k1_sha256_finalize(hash_ctx, &sha, state);
        memcpy(buf + 32, state, BK_L - 32);
#endif
        secp256k1_scalar_set_bytes(&k, buf, NULL);

        /* 1. Check 2D GLV split: r1 + r2*lambda == k (mod n) and |ma|,|mb| < 2^BK_SC_HALF_BITS. */
        secp256k1_scalar_split_lambda(&r1, &r2, &k);
        secp256k1_scalar_mul(&check_k, &r2, &lam);
        secp256k1_scalar_add(&check_k, &check_k, &r1);
        CHECK_T(secp256k1_scalar_eq(&check_k, &k), "glv split_lambda eq", i);

        bk_scalar_split_lambda_mag(ma, &sa, mb, &sb, &k);
        CHECK_T(sa == 1 || sa == -1, "glv sa sign", i);
        CHECK_T(sb == 1 || sb == -1, "glv sb sign", i);
        if (half_top_bits < 64) {
            CHECK_T((ma[BK_SC_HALF_WORDS - 1] >> half_top_bits) == 0, "glv ma width", i);
            CHECK_T((mb[BK_SC_HALF_WORDS - 1] >> half_top_bits) == 0, "glv mb width", i);
        }
        /* Cross-check r1, r2 directly against signed magnitudes (sa*ma, sb*mb). */
        {
            secp256k1_scalar mag_a, mag_b;
            memset(&mag_a, 0, sizeof(mag_a));
            memset(&mag_b, 0, sizeof(mag_b));
            for (w = 0; w < BK_SC_HALF_WORDS; w++) {
                mag_a.d[w] = ma[w];
                mag_b.d[w] = mb[w];
            }
            if (sa < 0) secp256k1_scalar_negate(&mag_a, &mag_a);
            if (sb < 0) secp256k1_scalar_negate(&mag_b, &mag_b);
            CHECK_T(secp256k1_scalar_eq(&r1, &mag_a), "glv r1 == sa*ma", i);
            CHECK_T(secp256k1_scalar_eq(&r2, &mag_b), "glv r2 == sb*mb", i);
        }

        /* 2. Differential check: secp256k1_ecmult_wnaf_small == secp256k1_ecmult_wnaf
         *    across w = 2..8 (and len = 0 boundary on i == 0). */
        if (i < 64) {
            int w_arg, j;
            int wnaf_ref[BK_WNAF_LEN];
            int8_t wnaf_sm[BK_WNAF_LEN];
            for (w_arg = 2; w_arg <= 8; w_arg++) {
                int len_ref = secp256k1_ecmult_wnaf(wnaf_ref, BK_WNAF_LEN, &r1, w_arg);
                int len_sm = secp256k1_ecmult_wnaf_small(wnaf_sm, BK_WNAF_LEN, &r1, w_arg);
                CHECK_T(len_sm == len_ref, "wnaf_small len eq", i * 10 + w_arg);
                for (j = 0; j < BK_WNAF_LEN; j++) {
                    CHECK_T((int)wnaf_sm[j] == wnaf_ref[j], "wnaf_small elem eq", i * 10 + w_arg);
                }
            }
            if (i == 0) {
                secp256k1_scalar zero_sc = secp256k1_scalar_zero;
                CHECK_T(secp256k1_ecmult_wnaf_small(wnaf_sm, 0, &zero_sc, 5) == 0, "wnaf_small len 0", 0);
            }
        }

        /* 3. Check 4D Eisenstein HGCD when k != 0. */
        if (!secp256k1_scalar_is_zero(&k) && bk_scalar_eisenstein_hgcd(v1, v2, u1, u2, &v_sc, &k)) {
            secp256k1_scalar s_v1, s_v2, s_u1, s_u2, lhs, rhs, v_check;
            hgcd_ok++;
            CHECK_T(!secp256k1_scalar_is_zero(&v_sc), "hgcd v != 0", i);
            CHECK_T(bk_si_bitlen_le(v1, 3, BK_SC_SPLIT_G4 + 3), "hgcd v1 width", i);
            CHECK_T(bk_si_bitlen_le(v2, 3, BK_SC_SPLIT_G4 + 3), "hgcd v2 width", i);
            CHECK_T(bk_si_bitlen_le(u1, 3, BK_SC_SPLIT_G4 + 3), "hgcd u1 width", i);
            CHECK_T(bk_si_bitlen_le(u2, 3, BK_SC_SPLIT_G4 + 3), "hgcd u2 width", i);

            test_si3_to_scalar(&s_v1, v1);
            test_si3_to_scalar(&s_v2, v2);
            test_si3_to_scalar(&s_u1, u1);
            test_si3_to_scalar(&s_u2, u2);
            secp256k1_scalar_mul(&v_check, &s_v2, &lam);
            secp256k1_scalar_add(&v_check, &v_check, &s_v1);
            CHECK_T(secp256k1_scalar_eq(&v_check, &v_sc), "hgcd v_out == v1 + v2*lam", i);
            secp256k1_scalar_mul(&lhs, &v_sc, &k);
            secp256k1_scalar_mul(&rhs, &s_u2, &lam);
            secp256k1_scalar_add(&rhs, &rhs, &s_u1);
            CHECK_T(secp256k1_scalar_eq(&lhs, &rhs), "hgcd v*k == u1 + u2*lam", i);
        }
    }
    CHECK_T(hgcd_ok > 500, "hgcd succeeded on almost all random scalars", hgcd_ok);

    /* 4. Targeted 64-bit word-aligned zero-limb scalars and long-0/1-run random scalars
     *    through GLV split, Eisenstein HGCD, and 4D verification (stresses pos += 64
     *    word-shift carry branches in ecmult_impl.h and scalar_impl.h). */
    {
        secp256k1_gej gj, pj, rj;
        secp256k1_ge pk_ge, r_ge;
        secp256k1_scalar sk_d, s_val, e_sc, v_sc, w_sc;
        uint64_t v1[3], v2[3], u1[3], u2[3];
        int tc, struct_ok = 0, struct_fail = 0;

        secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
        test_rand_scalar_nonzero(&sk_d);
        secp256k1_ecmult(&pj, &gj, &secp256k1_scalar_zero, &sk_d);
        secp256k1_ge_set_gej_var(&pk_ge, &pj);

        for (tc = 0; tc < 16 + 32 + test_count * 4; tc++) {
            secp256k1_scalar k_nonce, r1, r2, check_k;
            uint64_t ma[BK_SC_HALF_WORDS], mb[BK_SC_HALF_WORDS];
            int sa = 0, sb = 0;

            memset(&e_sc, 0, sizeof(e_sc));
            if (tc == 0) {
                e_sc.d[1] = 1; /* 2^64 */
            } else if (tc == 1) {
                e_sc.d[2] = 1; /* 2^128 */
            } else if (tc == 2) {
                e_sc.d[3] = 1; /* 2^192 */
            } else if (tc == 3) {
                e_sc.d[1] = 1; e_sc.d[0] = 1; /* 2^64 + 1 */
            } else if (tc == 4) {
                e_sc.d[1] = UINT64_MAX; e_sc.d[0] = UINT64_MAX; /* 2^128 - 1 */
            } else if (tc == 5) {
                e_sc.d[1] = 1;
                secp256k1_scalar_mul(&e_sc, &e_sc, &lam); /* lambda * 2^64 */
            } else if (tc == 6) {
                e_sc.d[2] = 1;
                secp256k1_scalar_mul(&e_sc, &e_sc, &lam); /* lambda * 2^128 */
            } else if (tc == 7) {
                /* 2^64 * small odd -> guarantees 64 trailing zeros in signed GLV half */
                e_sc.d[1] = 3;
            } else if (tc == 8) {
                /* Negation of 2^64 * 3 -> exercises negative 64-bit zero-limb carry */
                e_sc.d[1] = 3;
                secp256k1_scalar_negate(&e_sc, &e_sc);
            } else if (tc == 9) {
                e_sc.d[2] = 5;
                secp256k1_scalar_negate(&e_sc, &e_sc);
            } else if (tc == 10) {
                /* Small scalar 1: huge quotient in HGCD (triggers single-step / fallback paths) */
                secp256k1_scalar_set_int(&e_sc, 1);
            } else if (tc == 11) {
                secp256k1_scalar_set_int(&e_sc, 2);
            } else if (tc == 12) {
                secp256k1_scalar_set_int(&e_sc, 1);
                secp256k1_scalar_negate(&e_sc, &e_sc);
            } else if (tc == 13) {
                e_sc = lam;
            } else if (tc == 14) {
                secp256k1_scalar_negate(&e_sc, &lam);
            } else if (tc == 15) {
                /* Exact 2^64-aligned random scalar (low word == 0) */
                test_rand_scalar_nonzero(&e_sc);
                e_sc.d[0] = 0;
                if (secp256k1_scalar_is_zero(&e_sc)) e_sc.d[1] = 1;
            } else if (tc < 48) {
                /* Structured power-of-two / Eisenstein-aligned scalars (M-4/T-01):
                 * 2^j, 3*2^j, lam*2^j, -2^j, lam*2^j + 12345 to exercise both
                 * HGCD success and HGCD fallback paths deterministically. */
                int idx = tc - 16;
                int bit = (idx * 11) % (BK_SC_BITS - 4);
                int kind = idx % 5;
                e_sc.d[bit / 64] = (uint64_t)1 << (bit % 64);
                if (kind == 1) {
                    secp256k1_scalar three;
                    secp256k1_scalar_set_int(&three, 3);
                    secp256k1_scalar_mul(&e_sc, &e_sc, &three);
                } else if (kind == 2) {
                    secp256k1_scalar_mul(&e_sc, &e_sc, &lam);
                } else if (kind == 3) {
                    secp256k1_scalar_negate(&e_sc, &e_sc);
                } else if (kind == 4) {
                    secp256k1_scalar c12345;
                    secp256k1_scalar_mul(&e_sc, &e_sc, &lam);
                    secp256k1_scalar_set_int(&c12345, 12345);
                    secp256k1_scalar_add(&e_sc, &e_sc, &c12345);
                }
            } else {
                test_rand_scalar_nonzero(&e_sc);
                if ((tc & 7) == 0) {
                    e_sc.d[0] = 0;
                    if (secp256k1_scalar_is_zero(&e_sc)) e_sc.d[1] = 1;
                }
            }

            /* Verify GLV split and signed magnitudes. */
            secp256k1_scalar_split_lambda(&r1, &r2, &e_sc);
            secp256k1_scalar_mul(&check_k, &r2, &lam);
            secp256k1_scalar_add(&check_k, &check_k, &r1);
            CHECK_T(secp256k1_scalar_eq(&check_k, &e_sc), "glv word-aligned split eq", tc);
            bk_scalar_split_lambda_mag(ma, &sa, mb, &sb, &e_sc);

            /* Construct valid Schnorr-like equation R = k*G, s = k + e*d, and verify 4D == 1. */
            test_rand_scalar_nonzero(&k_nonce);
            if ((tc & 3) == 1) {
                /* Force w = -v*s to also exercise 64-bit zero-limb word shifts in 4D verify. */
                k_nonce.d[0] = 0;
                if (secp256k1_scalar_is_zero(&k_nonce)) k_nonce.d[1] = 1;
            }
            secp256k1_ecmult(&rj, &gj, &secp256k1_scalar_zero, &k_nonce);
            secp256k1_ge_set_gej_var(&r_ge, &rj);
            secp256k1_scalar_mul(&s_val, &e_sc, &sk_d);
            secp256k1_scalar_add(&s_val, &s_val, &k_nonce);

            if (bk_scalar_eisenstein_hgcd(v1, v2, u1, u2, &v_sc, &e_sc)) {
                if (tc < 48) struct_ok++;
                secp256k1_scalar_mul(&w_sc, &v_sc, &s_val);
                secp256k1_scalar_negate(&w_sc, &w_sc);
                CHECK_T(bk_ecmult_verify_4d(&r_ge, &pk_ge, v1, v2, u1, u2, &w_sc) == 1, "verify_4d word-aligned ok", tc);
            } else {
                if (tc < 48) struct_fail++;
#ifdef ENABLE_MODULE_SCHNORRSIG
                CHECK_T(bk_schnorr_verify_2d(&r_ge, &pk_ge, &e_sc, &s_val) == 1, "verify_2d hgcd fallback ok", tc);
#endif
            }
        }
        CHECK_T(struct_ok > 0 && struct_fail > 0, "structured hgcd scalars hit both 4D and 2D fallback", struct_fail);
    }
}

int main(int argc, char **argv) {
    test_count = bk_testrand_parse_iters(argc, argv, 32);
    bk_testrand_init(argc > 2 ? argv[2] : NULL);

    BK_FN(selftest)();
    test_hash_wide();
    test_group();
    test_glv_hgcd_stress();
    test_precomputed_ecmult();
    test_scratch();
    test_wnaf_fixed();
    test_ecmult_multi();
    test_ecmult_gen();
    test_ecmult_const();
    test_context_api();
    test_ec_keys_api();
    test_ecdsa_api();
#ifdef ENABLE_MODULE_ECDH
    test_ecdh_api();
#endif
#ifdef ENABLE_MODULE_RECOVERY
    test_recovery_api();
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    test_extrakeys_api();
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    test_schnorrsig_api();
    test_verify();
#endif
#ifdef ENABLE_MODULE_MUSIG
    test_musig_api();
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    test_ellswift_api();
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    test_silentpayments_api();
#endif
    if (failures) {
        printf("%s: %d verify tests FAILED\n", BK_NAME, failures);
        return EXIT_FAILURE;
    }
    printf("%s: all verify tests passed\n", BK_NAME);
    return EXIT_SUCCESS;
}
