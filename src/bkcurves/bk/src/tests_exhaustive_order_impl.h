/***********************************************************************
 * Copyright (c) 2016 Andrew Poelstra                                  *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* True upstream-style EXHAUSTIVE_TEST_ORDER small-order exhaustive test suite
 * for bk383 and bk511. Included from bk/src/tests_exhaustive.c when compiled
 * with -DEXHAUSTIVE_TEST_ORDER=<7|19|43|97>. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bk_impl.h"
#include "bk_testrand.h"
#include "ecmult_compute_table_impl.h"
#include "ecmult_gen_compute_table_impl.h"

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

static void ex_scalar_bytes(unsigned char out[BK_L], int v) {
    secp256k1_scalar sc;
    secp256k1_scalar_set_int(&sc, (unsigned int)v);
    secp256k1_scalar_get_bytes(out, &sc);
}

/* Encode small integer v in [0, EXHAUSTIVE_TEST_ORDER) so that FIPS 186-5
 * bits2int (which right-shifts by 1 bit since BK_SC_BITS == 8*BK_L - 1)
 * recovers v exactly. */
static void ex_ecdsa_msg_bytes(unsigned char out[BK_L], int v) {
    unsigned int shifted = ((unsigned int)v) << 1;
    memset(out, 0, BK_L);
    out[BK_L - 2] = (unsigned char)(shifted >> 8);
    out[BK_L - 1] = (unsigned char)(shifted & 0xffU);
}

static void ex_r_from_k(secp256k1_scalar *r, const secp256k1_ge *group, int k, int *overflow) {
    secp256k1_fe x = group[k].x;
    unsigned char x_bytes[BK_L];
    secp256k1_fe_normalize_var(&x);
    secp256k1_fe_get_bytes(x_bytes, &x);
    secp256k1_scalar_set_bytes(r, x_bytes, overflow);
}

/* Custom ECDSA nonce callback that steps through small integers mod EXHAUSTIVE_TEST_ORDER. */
static int ex_ecdsa_nonce_smallint(
    unsigned char *nonce,
    const unsigned char *msg,
    const unsigned char *key,
    const unsigned char *algo,
    void *data,
    unsigned int attempt
) {
    int *idata = (int *)data;
    (void)msg;
    (void)key;
    (void)algo;
    if (attempt > 0) {
        *idata = (*idata + 1) % EXHAUSTIVE_TEST_ORDER;
    }
    ex_scalar_bytes(nonce, *idata);
    return 1;
}

/* Custom Schnorr nonce callback: sets nonce[0] = EXHAUSTIVE_TEST_ORDER and
 * nonce[BK_L - 1] = k so nonce mod EXHAUSTIVE_TEST_ORDER == k while both
 * 32-byte halves are non-zero and differ from the 0xA5 sentinel. */
static int ex_schnorr_nonce_smallint(
    unsigned char *nonce,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key,
    const unsigned char *pk,
    const unsigned char *algo,
    size_t algolen,
    void *data
) {
    int k = *(const int *)data;
    (void)msg;
    (void)msglen;
    (void)key;
    (void)pk;
    (void)algo;
    (void)algolen;
    memset(nonce, 0, BK_L);
    nonce[0] = (unsigned char)EXHAUSTIVE_TEST_ORDER;
    nonce[BK_L - 1] = (unsigned char)k;
    return 1;
}

static void ex_test_scalar(void) {
    int a, b;
    for (a = 0; a < EXHAUSTIVE_TEST_ORDER; a++) {
        secp256k1_scalar sa, neg, half, inv, r1, r2, tmp;
        unsigned char buf[BK_L];
        int over = -1;

        secp256k1_scalar_set_int(&sa, (unsigned int)a);
        secp256k1_scalar_get_bytes(buf, &sa);
        secp256k1_scalar_set_bytes(&tmp, buf, &over);
        CHECK_EX(over == 0 && secp256k1_scalar_eq(&tmp, &sa), "ex scalar bytes rt", a);
        CHECK_EX(secp256k1_scalar_is_zero(&sa) == (a == 0), "ex scalar is_zero", a);
        CHECK_EX(secp256k1_scalar_is_one(&sa) == (a == 1), "ex scalar is_one", a);
        CHECK_EX(secp256k1_scalar_is_high(&sa) == (a > EXHAUSTIVE_TEST_ORDER / 2), "ex scalar is_high", a);

        secp256k1_scalar_negate(&neg, &sa);
        secp256k1_scalar_add(&tmp, &sa, &neg);
        CHECK_EX(secp256k1_scalar_is_zero(&tmp), "ex scalar a + (-a) == 0", a);

        secp256k1_scalar_half(&half, &sa);
        secp256k1_scalar_add(&tmp, &half, &half);
        CHECK_EX(secp256k1_scalar_eq(&tmp, &sa), "ex scalar 2*half == a", a);

        secp256k1_scalar_inverse(&inv, &sa);
        if (a == 0) {
            CHECK_EX(secp256k1_scalar_is_zero(&inv), "ex scalar inv(0) == 0", a);
        } else {
            secp256k1_scalar_mul(&tmp, &sa, &inv);
            CHECK_EX(secp256k1_scalar_is_one(&tmp), "ex scalar a*inv == 1", a);
        }

        secp256k1_scalar_split_lambda(&r1, &r2, &sa);
        secp256k1_scalar_set_int(&tmp, EXHAUSTIVE_TEST_LAMBDA);
        secp256k1_scalar_mul(&tmp, &tmp, &r2);
        secp256k1_scalar_add(&tmp, &tmp, &r1);
        CHECK_EX(secp256k1_scalar_eq(&tmp, &sa), "ex scalar split_lambda", a);

        for (b = 0; b < EXHAUSTIVE_TEST_ORDER; b++) {
            secp256k1_scalar sb, sum, prod;
            int ov;
            secp256k1_scalar_set_int(&sb, (unsigned int)b);
            ov = secp256k1_scalar_add(&sum, &sa, &sb);
            CHECK_EX(ov == (a + b >= EXHAUSTIVE_TEST_ORDER), "ex scalar add ov", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX((int)sum == (a + b) % EXHAUSTIVE_TEST_ORDER, "ex scalar add val", a * EXHAUSTIVE_TEST_ORDER + b);
            secp256k1_scalar_mul(&prod, &sa, &sb);
            CHECK_EX((int)prod == (a * b) % EXHAUSTIVE_TEST_ORDER, "ex scalar mul val", a * EXHAUSTIVE_TEST_ORDER + b);
        }
    }
}

static void ex_test_group(const secp256k1_ge *group, const secp256k1_gej *groupj) {
    int i, j;

    for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i++) {
        secp256k1_gej tmpj;
        secp256k1_ge tmp;
        secp256k1_fe z;

        /* Double */
        secp256k1_gej_double(&tmpj, &groupj[i]);
        CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[(2 * i) % EXHAUSTIVE_TEST_ORDER]), "ex gej_double", i);
        secp256k1_gej_double_var(&tmpj, &groupj[i], NULL);
        CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[(2 * i) % EXHAUSTIVE_TEST_ORDER]), "ex gej_double_var", i);

        /* Negate */
        if (i > 0) {
            secp256k1_ge_neg(&tmp, &group[i]);
            CHECK_EX(secp256k1_ge_eq_var(&tmp, &group[EXHAUSTIVE_TEST_ORDER - i]), "ex ge_neg", i);
            secp256k1_gej_neg(&tmpj, &groupj[i]);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[EXHAUSTIVE_TEST_ORDER - i]), "ex gej_neg", i);

            /* Endomorphism lambda */
            secp256k1_ge_mul_lambda(&tmp, &group[i]);
            CHECK_EX(secp256k1_ge_eq_var(&tmp, &group[(i * (int)EXHAUSTIVE_TEST_LAMBDA) % EXHAUSTIVE_TEST_ORDER]),
                     "ex ge_mul_lambda", i);

            /* Correct subgroup membership */
            CHECK_EX(secp256k1_ge_is_in_correct_subgroup(&group[i]) == 1, "ex subgroup valid", i);
        }

        /* Add every pair (i, j) */
        for (j = 0; j < EXHAUSTIVE_TEST_ORDER; j++) {
            int sum = (i + j) % EXHAUSTIVE_TEST_ORDER;
            secp256k1_gej_add_var(&tmpj, &groupj[i], &groupj[j], NULL);
            CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[sum]), "ex gej_add_var", i * EXHAUSTIVE_TEST_ORDER + j);
            if (j > 0) {
                secp256k1_gej_add_ge(&tmpj, &groupj[i], &group[j]);
                CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[sum]), "ex gej_add_ge", i * EXHAUSTIVE_TEST_ORDER + j);
                secp256k1_gej_add_ge_var(&tmpj, &groupj[i], &group[j], NULL);
                CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[sum]), "ex gej_add_ge_var", i * EXHAUSTIVE_TEST_ORDER + j);

                secp256k1_fe_set_int_unchecked(&z, (int)(j + 3));
                tmp = group[j];
                secp256k1_gej_add_zinv_var(&tmpj, &groupj[i], &tmp, &secp256k1_fe_one);
                CHECK_EX(secp256k1_gej_eq_ge_var(&tmpj, &group[sum]), "ex gej_add_zinv_var", i * EXHAUSTIVE_TEST_ORDER + j);
                (void)z;
            }
        }
    }

    /* Verify a twist point outside the prime-order subgroup is rejected. */
    {
        unsigned int x_try;
        int tested = 0;
        for (x_try = 1; x_try < 200; x_try++) {
            secp256k1_fe fx;
            secp256k1_ge cand;
            secp256k1_fe_set_int_unchecked(&fx, x_try);
            if (secp256k1_ge_set_xo_var(&cand, &fx, 0)) {
                int in_sub = secp256k1_ge_is_in_correct_subgroup(&cand);
                int found = 0;
                for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i++) {
                    if (secp256k1_ge_eq_var(&cand, &group[i])) {
                        found = 1;
                        break;
                    }
                }
                CHECK_EX(in_sub == found, "ex subgroup reject non-subgroup", (int)x_try);
                if (!found) {
                    tested = 1;
                    break;
                }
            }
        }
        CHECK_EX(tested == 1, "ex found non-subgroup point", 0);
    }
}

static void ex_test_ecmult(const BK_CONTEXT *ctx, const secp256k1_ge *group, const secp256k1_gej *groupj) {
    int r_log, i, j;

    /* ecmult_gen: all scalars in [0, EXHAUSTIVE_TEST_ORDER) */
    for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i++) {
        secp256k1_scalar sc;
        secp256k1_gej rj;
        secp256k1_scalar_set_int(&sc, (unsigned int)i);
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &rj, &sc);
        CHECK_EX(secp256k1_gej_eq_ge_var(&rj, &group[i]), "ex ecmult_gen", i);
    }

    /* ecmult_const and ecmult_const_xonly: all (i, j) in [0, EXHAUSTIVE_TEST_ORDER)^2 */
    for (j = 0; j < EXHAUSTIVE_TEST_ORDER; j++) {
        for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i++) {
            secp256k1_scalar sc;
            secp256k1_gej rj;
            secp256k1_fe out_x;
            int prod = (i * j) % EXHAUSTIVE_TEST_ORDER;
            secp256k1_scalar_set_int(&sc, (unsigned int)i);
            secp256k1_ecmult_const(&rj, &group[j], &sc);
            CHECK_EX(secp256k1_gej_eq_ge_var(&rj, &group[prod]), "ex ecmult_const", j * EXHAUSTIVE_TEST_ORDER + i);
            if (j > 0 && prod > 0) {
                CHECK_EX(secp256k1_ecmult_const_xonly(&out_x, &group[j].x, NULL, &sc, 1) == 1,
                         "ex ecmult_const_xonly ok", j * EXHAUSTIVE_TEST_ORDER + i);
                CHECK_EX(secp256k1_fe_equal(&out_x, &group[prod].x),
                         "ex ecmult_const_xonly eq", j * EXHAUSTIVE_TEST_ORDER + i);
            }
        }
    }

    /* ecmult: i * (r_log * G) + j * G == (i * r_log + j) * G */
    for (r_log = 1; r_log < EXHAUSTIVE_TEST_ORDER; r_log++) {
        for (j = 0; j < EXHAUSTIVE_TEST_ORDER; j++) {
            for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i++) {
                secp256k1_scalar na, ng;
                secp256k1_gej rj;
                secp256k1_scalar_set_int(&na, (unsigned int)i);
                secp256k1_scalar_set_int(&ng, (unsigned int)j);
                secp256k1_ecmult(&rj, &groupj[r_log], &na, &ng);
                CHECK_EX(secp256k1_gej_eq_ge_var(&rj, &group[(i * r_log + j) % EXHAUSTIVE_TEST_ORDER]),
                         "ex ecmult", (r_log * EXHAUSTIVE_TEST_ORDER + j) * EXHAUSTIVE_TEST_ORDER + i);
            }
        }
    }
}

struct ex_multi_data {
    secp256k1_scalar sc[2];
    secp256k1_ge pt[2];
};

static int ex_multi_cb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *cbdata) {
    const struct ex_multi_data *d = (const struct ex_multi_data *)cbdata;
    *sc = d->sc[idx];
    *pt = d->pt[idx];
    return 1;
}

static void ex_test_ecmult_multi(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    secp256k1_scratch *scratch = secp256k1_scratch_create(&ctx->error_callback, 4096 * 1024);
    int i, j, k, x, y;
    int step = (EXHAUSTIVE_TEST_ORDER <= 7) ? 1 : (EXHAUSTIVE_TEST_ORDER / 4);
    if (step < 1) step = 1;
    CHECK_EX(scratch != NULL, "ex scratch create", 0);

    for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i += step) {
        for (j = 0; j < EXHAUSTIVE_TEST_ORDER; j += step) {
            for (k = 0; k < EXHAUSTIVE_TEST_ORDER; k += step) {
                for (x = 0; x < EXHAUSTIVE_TEST_ORDER; x += step) {
                    for (y = 0; y < EXHAUSTIVE_TEST_ORDER; y += step) {
                        struct ex_multi_data d;
                        secp256k1_scalar gsc;
                        secp256k1_gej rj;
                        int want = (i * x + j * y + k) % EXHAUSTIVE_TEST_ORDER;
                        secp256k1_scalar_set_int(&d.sc[0], (unsigned int)i);
                        secp256k1_scalar_set_int(&d.sc[1], (unsigned int)j);
                        d.pt[0] = group[x];
                        d.pt[1] = group[y];
                        secp256k1_scalar_set_int(&gsc, (unsigned int)k);
                        CHECK_EX(secp256k1_ecmult_multi_var(&ctx->error_callback, scratch, &rj, &gsc, ex_multi_cb, &d, 2) == 1,
                                 "ex ecmult_multi_var", want);
                        CHECK_EX(secp256k1_gej_eq_ge_var(&rj, &group[want]), "ex ecmult_multi_var eq", want);
                        /* Also test Pippenger directly on the same 2 points. */
                        CHECK_EX(secp256k1_ecmult_pippenger_batch_single(&ctx->error_callback, scratch, &rj, &gsc, ex_multi_cb, &d, 2) == 1,
                                 "ex pippenger", want);
                        CHECK_EX(secp256k1_gej_eq_ge_var(&rj, &group[want]), "ex pippenger eq", want);
                    }
                }
            }
        }
    }
    secp256k1_scratch_destroy(&ctx->error_callback, scratch);
}

static void ex_test_ecdsa_sign_verify(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    int i, j, k;
    int step_sign = (EXHAUSTIVE_TEST_ORDER <= 19) ? 1 : (EXHAUSTIVE_TEST_ORDER / 11);
    int step_ver = (EXHAUSTIVE_TEST_ORDER <= 7) ? 1 : (EXHAUSTIVE_TEST_ORDER / 6);
    if (step_sign < 1) step_sign = 1;
    if (step_ver < 1) step_ver = 1;

    /* Exhaustive ECDSA sign across (msg, key, k). */
    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i += step_sign) {
        for (j = 1; j < EXHAUSTIVE_TEST_ORDER; j += step_sign) {
            for (k = 1; k < EXHAUSTIVE_TEST_ORDER; k += step_sign) {
                BK_ECDSA_SIGNATURE sig;
                BK_PUBKEY pk;
                secp256k1_scalar r, s, expected_r;
                unsigned char msg[BK_L], sk[BK_L];
                int k_cur = k;

                ex_ecdsa_msg_bytes(msg, i);
                ex_scalar_bytes(sk, j);
                CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "ex ecdsa pk", j);
                CHECK_EX(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, ex_ecdsa_nonce_smallint, &k_cur) == 1,
                         "ex ecdsa sign", (i * EXHAUSTIVE_TEST_ORDER + j) * EXHAUSTIVE_TEST_ORDER + k);
                secp256k1_ecdsa_signature_load(ctx, &r, &s, &sig);
                ex_r_from_k(&expected_r, group, k_cur, NULL);
                CHECK_EX(r == expected_r, "ex ecdsa r == expected_r", k_cur);
                CHECK_EX((k_cur * (int)s) % EXHAUSTIVE_TEST_ORDER == (i + (int)r * j) % EXHAUSTIVE_TEST_ORDER ||
                         (k_cur * (EXHAUSTIVE_TEST_ORDER - (int)s)) % EXHAUSTIVE_TEST_ORDER == (i + (int)r * j) % EXHAUSTIVE_TEST_ORDER,
                         "ex ecdsa s eq", k_cur);
                CHECK_EX(!secp256k1_scalar_is_high(&s), "ex ecdsa low-s", k_cur);
                CHECK_EX(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 1, "ex ecdsa verify signed", k_cur);
            }
        }
    }

    /* Exhaustive ECDSA verify across (s, r, msg, key). */
    {
        int s, r, msg_i, key_i;
        for (s = 1; s < EXHAUSTIVE_TEST_ORDER; s += step_ver) {
            for (r = 1; r < EXHAUSTIVE_TEST_ORDER; r += step_ver) {
                for (msg_i = 1; msg_i < EXHAUSTIVE_TEST_ORDER; msg_i += step_ver) {
                    for (key_i = 1; key_i < EXHAUSTIVE_TEST_ORDER; key_i += step_ver) {
                        BK_ECDSA_SIGNATURE sig;
                        BK_PUBKEY pk;
                        secp256k1_scalar r_s, s_s;
                        unsigned char msg[BK_L];
                        int should_verify = 0;

                        secp256k1_scalar_set_int(&r_s, (unsigned int)r);
                        secp256k1_scalar_set_int(&s_s, (unsigned int)s);
                        secp256k1_ecdsa_signature_save(&sig, &r_s, &s_s);
                        {
                            secp256k1_ge pk_ge = group[key_i];
                            secp256k1_pubkey_save(&pk, &pk_ge);
                        }
                        ex_ecdsa_msg_bytes(msg, msg_i);

                        if (!secp256k1_scalar_is_high(&s_s)) {
                            for (k = 1; k < EXHAUSTIVE_TEST_ORDER; k++) {
                                secp256k1_scalar rk;
                                ex_r_from_k(&rk, group, k, NULL);
                                if ((int)rk == r &&
                                    (k * s) % EXHAUSTIVE_TEST_ORDER == (msg_i + r * key_i) % EXHAUSTIVE_TEST_ORDER) {
                                    should_verify = 1;
                                    break;
                                }
                            }
                        }
                        CHECK_EX(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == should_verify,
                                 "ex ecdsa verify exhaustive", s * 1000 + r);
                    }
                }
            }
        }
    }
}

#ifdef ENABLE_MODULE_RECOVERY
static void ex_test_recovery(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    int i, j, k;
    int step = (EXHAUSTIVE_TEST_ORDER <= 19) ? 1 : (EXHAUSTIVE_TEST_ORDER / 9);
    if (step < 1) step = 1;

    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i += step) {
        for (j = 1; j < EXHAUSTIVE_TEST_ORDER; j += step) {
            for (k = 1; k < EXHAUSTIVE_TEST_ORDER; k += step) {
                BK_ECDSA_RECOVERABLE_SIGNATURE rsig;
                BK_ECDSA_SIGNATURE sig;
                secp256k1_scalar r, s, expected_r;
                secp256k1_fe ry;
                unsigned char msg[BK_L], sk[BK_L];
                int k_cur = k, recid = -1, overflow = 0, expected_recid;

                ex_ecdsa_msg_bytes(msg, i);
                ex_scalar_bytes(sk, j);
                CHECK_EX(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, sk, ex_ecdsa_nonce_smallint, &k_cur) == 1,
                         "ex rec sign", k);
                secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, &rsig);
                ex_r_from_k(&expected_r, group, k_cur, &overflow);
                CHECK_EX(r == expected_r, "ex rec r eq", k_cur);

                expected_recid = overflow ? 2 : 0;
                ry = group[k_cur].y;
                secp256k1_fe_normalize_var(&ry);
                if ((k_cur * (int)s) % EXHAUSTIVE_TEST_ORDER == (i + (int)r * j) % EXHAUSTIVE_TEST_ORDER) {
                    expected_recid |= secp256k1_fe_is_odd(&ry);
                } else {
                    expected_recid |= !secp256k1_fe_is_odd(&ry);
                }
                CHECK_EX(recid == expected_recid, "ex rec recid", k_cur);
                CHECK_EX(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig, &rsig) == 1, "ex rec convert", k_cur);
            }
        }
    }
}
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
static void ex_test_extrakeys(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    int sk_i, tw_i;
    for (sk_i = 1; sk_i < EXHAUSTIVE_TEST_ORDER; sk_i++) {
        unsigned char sk[BK_L], sk_out[BK_L];
        BK_KEYPAIR kp;
        BK_PUBKEY pk;
        secp256k1_ge ge;

        ex_scalar_bytes(sk, sk_i);
        CHECK_EX(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "ex kp create", sk_i);
        CHECK_EX(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "ex kp pub", sk_i);
        CHECK_EX(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1 && memcmp(sk, sk_out, BK_L) == 0, "ex kp sec", sk_i);
        CHECK_EX(secp256k1_pubkey_load(ctx, &ge, &pk) == 1, "ex kp pub load", sk_i);
        CHECK_EX(secp256k1_ge_eq_var(&ge, &group[sk_i]), "ex kp pub eq", sk_i);

        for (tw_i = 0; tw_i < EXHAUSTIVE_TEST_ORDER; tw_i++) {
            BK_KEYPAIR kp2 = kp;
            unsigned char tw[BK_L];
            int expect_ok = ((sk_i + tw_i) % EXHAUSTIVE_TEST_ORDER) != 0;
            ex_scalar_bytes(tw, tw_i);
            CHECK_EX(BK_FN(keypair_tweak_add)(ctx, &kp2, tw) == expect_ok, "ex kp tweak", sk_i * EXHAUSTIVE_TEST_ORDER + tw_i);
            if (expect_ok) {
                CHECK_EX(BK_FN(keypair_pub)(ctx, &pk, &kp2) == 1, "ex kp tweak pub", tw_i);
                CHECK_EX(secp256k1_pubkey_load(ctx, &ge, &pk) == 1, "ex kp tweak load", tw_i);
                CHECK_EX(secp256k1_ge_eq_var(&ge, &group[(sk_i + tw_i) % EXHAUSTIVE_TEST_ORDER]), "ex kp tweak eq", tw_i);
            }
        }
    }
}
#endif

#ifdef ENABLE_MODULE_ECDH
static void ex_test_ecdh(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    int a, b;
    for (a = 1; a < EXHAUSTIVE_TEST_ORDER; a++) {
        for (b = 1; b < EXHAUSTIVE_TEST_ORDER; b++) {
            unsigned char ska[BK_L], skb[BK_L], out1[32], out2[32];
            BK_PUBKEY pka, pkb;
            secp256k1_ge ga = group[a], gb = group[b];
            ex_scalar_bytes(ska, a);
            ex_scalar_bytes(skb, b);
            secp256k1_pubkey_save(&pka, &ga);
            secp256k1_pubkey_save(&pkb, &gb);
            CHECK_EX(BK_FN(ecdh)(ctx, out1, &pkb, ska, NULL, NULL) == 1, "ex ecdh 1", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(BK_FN(ecdh)(ctx, out2, &pka, skb, NULL, NULL) == 1, "ex ecdh 2", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(memcmp(out1, out2, 32) == 0, "ex ecdh sym", a * EXHAUSTIVE_TEST_ORDER + b);
        }
    }
}
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
#if BK_CURVE == 383
#define BK_EX_SCHNORR_EP_INIT BK383_SCHNORRSIG_EXTRAPARAMS_INIT
#else
#define BK_EX_SCHNORR_EP_INIT BK511_SCHNORRSIG_EXTRAPARAMS_INIT
#endif
static void ex_test_schnorrsig(const BK_CONTEXT *ctx) {
    int d, k;
    unsigned char msg[32];
    memset(msg, 0x42, sizeof(msg));

    for (d = 1; d < EXHAUSTIVE_TEST_ORDER; d++) {
        unsigned char sk[BK_L];
        BK_KEYPAIR kp;
        BK_PUBKEY pk;
        ex_scalar_bytes(sk, d);
        CHECK_EX(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "ex schnorr kp", d);
        CHECK_EX(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "ex schnorr pk", d);

        for (k = 1; k < EXHAUSTIVE_TEST_ORDER; k++) {
            unsigned char sig[2 * BK_L];
            BK_SCHNORRSIG_EXTRAPARAMS ep = BK_EX_SCHNORR_EP_INIT;
            int k_val = k;
            ep.noncefp = ex_schnorr_nonce_smallint;
            ep.ndata = &k_val;

            CHECK_EX(BK_FN(schnorrsig_sign_custom)(ctx, sig, msg, sizeof(msg), &kp, &ep) == 1,
                     "ex schnorr sign", d * EXHAUSTIVE_TEST_ORDER + k);
            CHECK_EX(BK_FN(schnorrsig_verify)(ctx, sig, msg, sizeof(msg), &pk) == 1,
                     "ex schnorr verify", d * EXHAUSTIVE_TEST_ORDER + k);

            /* Flip s -> must fail */
            sig[2 * BK_L - 1] ^= 1;
            CHECK_EX(BK_FN(schnorrsig_verify)(ctx, sig, msg, sizeof(msg), &pk) == 0,
                     "ex schnorr bad s", d * EXHAUSTIVE_TEST_ORDER + k);
            sig[2 * BK_L - 1] ^= 1;

            /* Wrong message -> fails iff challenge mod EXHAUSTIVE_TEST_ORDER differs */
            {
                secp256k1_scalar e_orig, e_bad;
                unsigned char pk_enc[BK_L];
                secp256k1_ge pk_ge;
                CHECK_EX(secp256k1_pubkey_load(ctx, &pk_ge, &pk) == 1, "ex schnorr pk load", d);
                secp256k1_eckey_pubkey_serialize_compressed(&pk_ge, pk_enc);
                bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e_orig, sig, pk_enc, msg, sizeof(msg));
                msg[0] ^= 1;
                bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e_bad, sig, pk_enc, msg, sizeof(msg));
                CHECK_EX(BK_FN(schnorrsig_verify)(ctx, sig, msg, sizeof(msg), &pk) == secp256k1_scalar_eq(&e_orig, &e_bad),
                         "ex schnorr bad msg", d * EXHAUSTIVE_TEST_ORDER + k);
                msg[0] ^= 1;
            }
        }
    }
}
#endif

#ifdef ENABLE_MODULE_MUSIG
static void ex_test_musig(const BK_CONTEXT *ctx) {
    int a, b;
    int step = (EXHAUSTIVE_TEST_ORDER <= 19) ? 1 : (EXHAUSTIVE_TEST_ORDER / 10);
    unsigned char msg[32];
    if (step < 1) step = 1;
    memset(msg, 0x5A, sizeof(msg));

    for (a = 1; a < EXHAUSTIVE_TEST_ORDER; a += step) {
        for (b = 1; b < EXHAUSTIVE_TEST_ORDER; b += step) {
            unsigned char ska[BK_L], skb[BK_L];
            unsigned char rand1[BK_L], rand2[BK_L];
            BK_KEYPAIR kpa, kpb;
            BK_PUBKEY pka, pkb, agg_pk;
            const BK_PUBKEY *pks[2];
            BK_MUSIG_KEYAGG_CACHE cache;
            BK_MUSIG_SECNONCE sn1, sn2;
            BK_MUSIG_PUBNONCE pn1, pn2;
            const BK_MUSIG_PUBNONCE *pns[2];
            BK_MUSIG_AGGNONCE aggnonce;
            BK_MUSIG_SESSION session;
            BK_MUSIG_PARTIAL_SIG psig1, psig2;
            const BK_MUSIG_PARTIAL_SIG *psigs[2];
            unsigned char sig[2 * BK_L];

            ex_scalar_bytes(ska, a);
            ex_scalar_bytes(skb, b);
            CHECK_EX(BK_FN(keypair_create)(ctx, &kpa, ska) == 1, "ex musig kpa", a);
            CHECK_EX(BK_FN(keypair_create)(ctx, &kpb, skb) == 1, "ex musig kpb", b);
            CHECK_EX(BK_FN(keypair_pub)(ctx, &pka, &kpa) == 1, "ex musig pka", a);
            CHECK_EX(BK_FN(keypair_pub)(ctx, &pkb, &kpb) == 1, "ex musig pkb", b);
            pks[0] = &pka;
            pks[1] = &pkb;

            if (!BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pks, 2)) {
                /* KeyAgg can hit point-at-infinity with prob 1/EXHAUSTIVE_TEST_ORDER. */
                continue;
            }
            memset(rand1, 0x11, BK_L); rand1[0] = (unsigned char)a; rand1[1] = (unsigned char)b;
            memset(rand2, 0x22, BK_L); rand2[0] = (unsigned char)b; rand2[1] = (unsigned char)a;
            if (!BK_FN(musig_nonce_gen)(ctx, &sn1, &pn1, rand1, ska, &pka, msg, &cache, NULL) ||
                !BK_FN(musig_nonce_gen)(ctx, &sn2, &pn2, rand2, skb, &pkb, msg, &cache, NULL)) {
                continue;
            }
            pns[0] = &pn1; pns[1] = &pn2;
            CHECK_EX(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pns, 2) == 1, "ex musig nonce_agg", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1, "ex musig process", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(BK_FN(musig_partial_sign)(ctx, &psig1, &sn1, &kpa, &cache, &session) == 1, "ex musig psign1", a);
            CHECK_EX(BK_FN(musig_partial_sign)(ctx, &psig2, &sn2, &kpb, &cache, &session) == 1, "ex musig psign2", b);
            CHECK_EX(BK_FN(musig_partial_sig_verify)(ctx, &psig1, &pn1, &pka, &cache, &session) == 1, "ex musig pver1", a);
            CHECK_EX(BK_FN(musig_partial_sig_verify)(ctx, &psig2, &pn2, &pkb, &cache, &session) == 1, "ex musig pver2", b);
            psigs[0] = &psig1; psigs[1] = &psig2;
            CHECK_EX(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psigs, 2) == 1, "ex musig agg", a * EXHAUSTIVE_TEST_ORDER + b);
            /* BIP-327 replaces R = R1 + b*R2 == infinity with G in fin_nonce, so the
             * aggregated sig verifies iff R1 + b*R2 != infinity. */
            {
                secp256k1_ge agg_pts[2];
                bk_musig_session_internal sess_i;
                secp256k1_gej rj;
                int expect_valid;
                CHECK_EX(bk_musig_aggnonce_load(ctx, agg_pts, &aggnonce) == 1, "ex musig agg load", a);
                CHECK_EX(bk_musig_session_load(ctx, &sess_i, &session) == 1, "ex musig sess load", a);
                secp256k1_gej_set_ge(&rj, &agg_pts[1]);
                secp256k1_ecmult(&rj, &rj, &sess_i.noncecoef, NULL);
                secp256k1_gej_add_ge_var(&rj, &rj, &agg_pts[0], NULL);
                expect_valid = !secp256k1_gej_is_infinity(&rj);
                CHECK_EX(BK_FN(schnorrsig_verify)(ctx, sig, msg, sizeof(msg), &agg_pk) == expect_valid,
                         "ex musig verify", a * EXHAUSTIVE_TEST_ORDER + b);
            }
        }
    }
}
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
static void ex_test_ellswift(const BK_CONTEXT *ctx, const secp256k1_ge *group) {
    int a, b;
    unsigned char ell[EXHAUSTIVE_TEST_ORDER][2 * BK_L];
    unsigned char sk[EXHAUSTIVE_TEST_ORDER][BK_L];

    for (a = 1; a < EXHAUSTIVE_TEST_ORDER; a++) {
        BK_PUBKEY dec;
        secp256k1_ge ge;
        ex_scalar_bytes(sk[a], a);
        CHECK_EX(BK_FN(ellswift_create)(ctx, ell[a], sk[a], NULL) == 1, "ex ellswift create", a);
        CHECK_EX(BK_FN(ellswift_decode)(ctx, &dec, ell[a]) == 1, "ex ellswift decode", a);
        CHECK_EX(secp256k1_pubkey_load(ctx, &ge, &dec) == 1, "ex ellswift load", a);
        CHECK_EX(secp256k1_fe_equal(&ge.x, &group[a].x), "ex ellswift x eq", a);
    }

    for (a = 1; a < EXHAUSTIVE_TEST_ORDER; a++) {
        for (b = 1; b < EXHAUSTIVE_TEST_ORDER; b++) {
            unsigned char s1[32], s2[32];
            CHECK_EX(BK_FN(ellswift_xdh)(ctx, s1, ell[a], ell[b], sk[a], 0,
                                         BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1,
                     "ex ellswift xdh 1", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(BK_FN(ellswift_xdh)(ctx, s2, ell[a], ell[b], sk[b], 1,
                                         BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1,
                     "ex ellswift xdh 2", a * EXHAUSTIVE_TEST_ORDER + b);
            CHECK_EX(memcmp(s1, s2, 32) == 0, "ex ellswift xdh sym", a * EXHAUSTIVE_TEST_ORDER + b);
        }
    }
}
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
static void ex_test_silentpayments(const BK_CONTEXT *ctx) {
    int a, bs;
    int step = (EXHAUSTIVE_TEST_ORDER <= 19) ? 1 : (EXHAUSTIVE_TEST_ORDER / 10);
    unsigned char outpoint[36];
    if (step < 1) step = 1;
    memset(outpoint, 0x33, sizeof(outpoint));

    for (a = 1; a < EXHAUSTIVE_TEST_ORDER; a += step) {
        for (bs = 1; bs < EXHAUSTIVE_TEST_ORDER; bs += step) {
            int bsp = ((a + bs) % (EXHAUSTIVE_TEST_ORDER - 1)) + 1;
            unsigned char sk_a[BK_L], sk_scan[BK_L], sk_spend[BK_L];
            BK_PUBKEY pk_a, pk_scan, pk_spend, out_pk;
            BK_PUBKEY *out_pks[1];
            const BK_PUBKEY *prev_pks[1];
            const BK_PUBKEY *tx_outs[1];
            const unsigned char *sks[1];
            BK_SP_RECIPIENT rec;
            const BK_SP_RECIPIENT *recs[1];
            BK_SP_PREVOUTS_SUMMARY sum;
            BK_SP_FOUND_OUTPUT found;
            BK_SP_FOUND_OUTPUT *founds[1];
            uint32_t n_found = 0;

            ex_scalar_bytes(sk_a, a);
            ex_scalar_bytes(sk_scan, bs);
            ex_scalar_bytes(sk_spend, bsp);
            CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk_a, sk_a) == 1, "ex sp pka", a);
            CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk_scan, sk_scan) == 1, "ex sp pkscan", bs);
            CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &pk_spend, sk_spend) == 1, "ex sp pkspend", bsp);

            rec.scan_pubkey = pk_scan;
            rec.spend_pubkey = pk_spend;
            rec.index = 0;
            recs[0] = &rec;
            out_pks[0] = &out_pk;
            sks[0] = sk_a;
            prev_pks[0] = &pk_a;

            if (!BK_FN(silentpayments_sender_create_outputs)(ctx, out_pks, recs, 1, outpoint, NULL, 0, sks, 1)) {
                /* Small-order hash tweak can hit 0 or -spend_key with prob ~2/N. */
                continue;
            }
            if (!BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint, prev_pks, 1)) {
                continue;
            }
            tx_outs[0] = &out_pk;
            founds[0] = &found;
            CHECK_EX(BK_FN(silentpayments_recipient_scan_outputs)(
                         ctx, founds, &n_found, tx_outs, 1, sk_scan, &sum, &pk_spend, NULL, NULL) == 1,
                     "ex sp scan", a * EXHAUSTIVE_TEST_ORDER + bs);
            CHECK_EX(n_found == 1 && found.found_with_label == 0, "ex sp found 1", a * EXHAUSTIVE_TEST_ORDER + bs);

            /* Verify spend_key + tweak yields out_pk. */
            {
                unsigned char derived_sk[BK_L];
                BK_PUBKEY derived_pk;
                memcpy(derived_sk, sk_spend, BK_L);
                CHECK_EX(BK_FN(ec_seckey_tweak_add)(ctx, derived_sk, found.tweak) == 1, "ex sp tweak sk", a);
                CHECK_EX(BK_FN(ec_pubkey_create)(ctx, &derived_pk, derived_sk) == 1, "ex sp derived pk", a);
                CHECK_EX(BK_FN(ec_pubkey_cmp)(ctx, &derived_pk, &out_pk) == 0, "ex sp pk match", a);
            }
        }
    }
}
#endif

int main(void) {
    secp256k1_ge group[EXHAUSTIVE_TEST_ORDER];
    secp256k1_gej groupj[EXHAUSTIVE_TEST_ORDER];
    BK_CONTEXT *ctx;
    unsigned char seed32[32];
    int i;

    bk_testrand_init(NULL);

    /* Dynamically compute ecmult and ecmult_gen tables for the small-order generator. */
    secp256k1_ecmult_compute_two_tables(bk_pre_g, bk_pre_g_split, WINDOW_G, &secp256k1_ge_const_g);
    secp256k1_ecmult_gen_compute_table(&bk_ecmult_gen_prec_table[0][0], &secp256k1_ge_const_g,
                                       COMB_BLOCKS, COMB_TEETH, COMB_SPACING);

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_EX(ctx != NULL, "ex ctx create", 0);

    /* Build group table: group[i] = i * G for i in [0, EXHAUSTIVE_TEST_ORDER). */
    secp256k1_gej_set_infinity(&groupj[0]);
    secp256k1_ge_set_infinity(&group[0]);
    secp256k1_gej_set_ge(&groupj[1], &secp256k1_ge_const_g);
    group[1] = secp256k1_ge_const_g;
    for (i = 2; i < EXHAUSTIVE_TEST_ORDER; i++) {
        secp256k1_gej_add_ge_var(&groupj[i], &groupj[i - 1], &secp256k1_ge_const_g, NULL);
        secp256k1_ge_set_gej_var(&group[i], &groupj[i]);
    }
    /* Verify order: EXHAUSTIVE_TEST_ORDER * G == infinity. */
    {
        secp256k1_gej ord_chk;
        secp256k1_gej_add_ge_var(&ord_chk, &groupj[EXHAUSTIVE_TEST_ORDER - 1], &secp256k1_ge_const_g, NULL);
        CHECK_EX(secp256k1_gej_is_infinity(&ord_chk), "ex order*G == inf", EXHAUSTIVE_TEST_ORDER);
    }

    ex_test_scalar();
    ex_test_group(group, groupj);
    ex_test_ecmult(ctx, group, groupj);
    ex_test_ecmult_multi(ctx, group);

    /* Randomize context (blinding) and re-verify group with non-trivial Jacobian Z + ecmult_gen. */
    bk_testrand_bytes_test(seed32, sizeof(seed32));
    CHECK_EX(BK_FN(context_randomize)(ctx, seed32) == 1, "ex ctx randomize", 0);
    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i++) {
        secp256k1_fe z;
        secp256k1_fe_set_int_unchecked(&z, (int)(i * 17 + 3));
        secp256k1_gej_rescale(&groupj[i], &z);
    }
    ex_test_group(group, groupj);
    ex_test_ecmult(ctx, group, groupj);

    ex_test_ecdsa_sign_verify(ctx, group);
#ifdef ENABLE_MODULE_RECOVERY
    ex_test_recovery(ctx, group);
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    ex_test_extrakeys(ctx, group);
#endif
#ifdef ENABLE_MODULE_ECDH
    ex_test_ecdh(ctx, group);
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    ex_test_schnorrsig(ctx);
#endif
#ifdef ENABLE_MODULE_MUSIG
    ex_test_musig(ctx);
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    ex_test_ellswift(ctx, group);
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    ex_test_silentpayments(ctx);
#endif

    BK_FN(context_destroy)(ctx);

    if (failures) {
        fprintf(stderr, "BK%d (EXHAUSTIVE_TEST_ORDER=%d): %d tests FAILED\n",
                BK_CURVE, EXHAUSTIVE_TEST_ORDER, failures);
        return EXIT_FAILURE;
    }
    printf("BK%d (EXHAUSTIVE_TEST_ORDER=%d): all exhaustive order tests passed\n",
           BK_CURVE, EXHAUSTIVE_TEST_ORDER);
    return EXIT_SUCCESS;
}
