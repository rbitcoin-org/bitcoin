/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Group, hash and Schnorr verification tests for one curve
 * (-DBK_CURVE=383|511). Data from bk/tools/gen_sigdata.py. */

#include <stdio.h>

#include "bk_impl.h"

#if BK_CURVE == 383
#include "testdata/bk383_sigs.h"
#else
#include "testdata/bk511_sigs.h"
#endif

static int failures = 0;
#define CHECK_T(cond, what, i) do { if (!(cond)) { \
    fprintf(stderr, "FAIL: %s (case %d) at %s:%d\n", what, (int)(i), __FILE__, __LINE__); failures++; } } while (0)

static int verify_case(const unsigned char *pk, const unsigned char *sig, size_t siglen,
                       const unsigned char *msg, size_t msglen) {
    BK_PUBKEY p;
    if (siglen != 2 * BK_L) {
        return 0;
    }
    if (!BK_FN(pubkey_parse)(&p, pk)) {
        return 0;
    }
    return BK_FN(schnorr_verify)(sig, msg, msglen, &p);
}

static void test_xmd(void) {
    int i;
    for (i = 0; i < TD_XMD_COUNT; i++) {
        unsigned char out[256];
        const unsigned char *piece = td_xmd[i].msg;
        size_t len = td_xmd[i].msglen;
        bk_xmd(out, td_xmd[i].outlen, td_xmd_dst, sizeof(td_xmd_dst), &piece, &len, 1);
        CHECK_T(memcmp(out, td_xmd[i].out, td_xmd[i].outlen) == 0, "expand_message_xmd RFC 9380 K.1", i);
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
}

static void test_verify(void) {
    int i;
    for (i = 0; i < TD_BIP_COUNT; i++) {
        int got = verify_case(td_bip[i].pk, td_bip[i].sig, td_bip[i].siglen,
                              td_bip_msgs + td_bip[i].msgoff, td_bip[i].msglen);
        CHECK_T(got == td_bip[i].expect, "BIP test vector", i);
    }
    for (i = 0; i < TD_BENCH_COUNT; i++) {
        unsigned char sig[2 * BK_L], msg[32];
        const unsigned char *m = td_bench_msgs + td_bench[i].msgoff;
        CHECK_T(verify_case(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, m, 32), "reference signature", i);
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

int main(void) {
    if (!BK_FN(init)()) {
        printf("%s: skipped (this CPU lacks the BMI2/ADX instructions this build uses)\n", BK_NAME);
        return 0;
    }
    test_xmd();
    test_group();
    test_verify();
    if (failures) {
        printf("%s: %d verify tests FAILED\n", BK_NAME, failures);
        return 1;
    }
    printf("%s: all verify tests passed\n", BK_NAME);
    return 0;
}
