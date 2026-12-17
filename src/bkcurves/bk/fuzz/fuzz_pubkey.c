/* libFuzzer target: public key parsing, serialization, comparison, negation,
 * combination, tweaking, keypair ops, and ECDH symmetry for bk383/bk511. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bk_impl.h"

#define FUZZ_CHECK(cond) do { if (!(cond)) abort(); } while (0)

static BK_CONTEXT *g_ctx = NULL;

static BK_CONTEXT *fuzz_ctx(void) {
    if (g_ctx == NULL) {
        g_ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
        FUZZ_CHECK(g_ctx != NULL);
    }
    return g_ctx;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    BK_CONTEXT *ctx = fuzz_ctx();
    BK_PUBKEY pk1, pk2, tmp;
    unsigned char comp[BK_L];
    unsigned char uncomp[2 * BK_L + 1];
    size_t len;

    /* 1. Arbitrary-length pubkey parse -> compressed & uncompressed roundtrips. */
    if (BK_FN(ec_pubkey_parse)(ctx, &pk1, data, size)) {
        len = sizeof(comp);
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk1, BK_EC_COMPRESSED) == 1);
        FUZZ_CHECK(len == BK_L);
        FUZZ_CHECK(BK_FN(ec_pubkey_parse)(ctx, &tmp, comp, len) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &pk1, &tmp) == 0);

        len = sizeof(uncomp);
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk1, BK_EC_UNCOMPRESSED) == 1);
        FUZZ_CHECK(len == 2 * BK_L + 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_parse)(ctx, &tmp, uncomp, len) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &pk1, &tmp) == 0);

        /* Negation is an involution, and P + (-P) == infinity (combine returns 0). */
        tmp = pk1;
        FUZZ_CHECK(BK_FN(ec_pubkey_negate)(ctx, &tmp) == 1);
        {
            const BK_PUBKEY *pair[2];
            BK_PUBKEY sum;
            pair[0] = &pk1;
            pair[1] = &tmp;
            FUZZ_CHECK(BK_FN(ec_pubkey_combine)(ctx, &sum, pair, 2) == 0);
        }
        FUZZ_CHECK(BK_FN(ec_pubkey_negate)(ctx, &tmp) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &pk1, &tmp) == 0);
    }

    /* 2. Two compressed pubkeys + tweak scalar: combine commutativity & tweak consistency. */
    if (size >= 3 * BK_L) {
        int ok1 = BK_FN(ec_pubkey_parse)(ctx, &pk1, data, BK_L);
        int ok2 = BK_FN(ec_pubkey_parse)(ctx, &pk2, data + BK_L, BK_L);
        const unsigned char *tw = data + 2 * BK_L;

        if (ok1 && ok2) {
            const BK_PUBKEY *ab[2], *ba[2];
            BK_PUBKEY s1, s2;
            int r1, r2;
            ab[0] = &pk1; ab[1] = &pk2;
            ba[0] = &pk2; ba[1] = &pk1;
            r1 = BK_FN(ec_pubkey_combine)(ctx, &s1, ab, 2);
            r2 = BK_FN(ec_pubkey_combine)(ctx, &s2, ba, 2);
            FUZZ_CHECK(r1 == r2);
            if (r1) {
                FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &s1, &s2) == 0);
            }
        }

        if (ok1 && BK_FN(ec_seckey_verify)(ctx, tw)) {
            BK_PUBKEY p_tw = pk1, g_tw, comb;
            const BK_PUBKEY *arr[2];
            int r_tw, r_comb;
            FUZZ_CHECK(BK_FN(ec_pubkey_create)(ctx, &g_tw, tw) == 1);
            r_tw = BK_FN(ec_pubkey_tweak_add)(ctx, &p_tw, tw);
            arr[0] = &pk1; arr[1] = &g_tw;
            r_comb = BK_FN(ec_pubkey_combine)(ctx, &comb, arr, 2);
            FUZZ_CHECK(r_tw == r_comb);
            if (r_tw) {
                FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &p_tw, &comb) == 0);
            }
            /* Tweak mul by tw then by tw^{-1} or check valid output. */
            p_tw = pk1;
            FUZZ_CHECK(BK_FN(ec_pubkey_tweak_mul)(ctx, &p_tw, tw) == 1);
            len = sizeof(comp);
            FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &p_tw, BK_EC_COMPRESSED) == 1);
            FUZZ_CHECK(BK_FN(ec_pubkey_parse)(ctx, &tmp, comp, len) == 1);
            FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &p_tw, &tmp) == 0);
        }
    }

    /* 3. Two valid seckeys: keypair tweak parity and ECDH symmetry. */
    if (size >= 2 * BK_L &&
        BK_FN(ec_seckey_verify)(ctx, data) &&
        BK_FN(ec_seckey_verify)(ctx, data + BK_L)) {
        unsigned char sk1[BK_L], sk2[BK_L];
        memcpy(sk1, data, BK_L);
        memcpy(sk2, data + BK_L, BK_L);
        FUZZ_CHECK(BK_FN(ec_pubkey_create)(ctx, &pk1, sk1) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_create)(ctx, &pk2, sk2) == 1);

#ifdef ENABLE_MODULE_ECDH
        {
            unsigned char out1[32], out2[32];
            FUZZ_CHECK(BK_FN(ecdh)(ctx, out1, &pk2, sk1, NULL, NULL) == 1);
            FUZZ_CHECK(BK_FN(ecdh)(ctx, out2, &pk1, sk2, NULL, NULL) == 1);
            FUZZ_CHECK(memcmp(out1, out2, 32) == 0);
        }
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
        {
            BK_KEYPAIR kp;
            BK_PUBKEY kp_pk, pk_tw = pk1;
            unsigned char sk_tw[BK_L], kp_sk[BK_L];
            int r_kp, r_sk, r_pk;
            memcpy(sk_tw, sk1, BK_L);
            FUZZ_CHECK(BK_FN(keypair_create)(ctx, &kp, sk1) == 1);
            r_kp = BK_FN(keypair_tweak_add)(ctx, &kp, sk2);
            r_sk = BK_FN(ec_seckey_tweak_add)(ctx, sk_tw, sk2);
            r_pk = BK_FN(ec_pubkey_tweak_add)(ctx, &pk_tw, sk2);
            FUZZ_CHECK(r_kp == r_sk && r_sk == r_pk);
            if (r_kp) {
                FUZZ_CHECK(BK_FN(keypair_pub)(ctx, &kp_pk, &kp) == 1);
                FUZZ_CHECK(BK_FN(keypair_sec)(ctx, kp_sk, &kp) == 1);
                FUZZ_CHECK(memcmp(kp_sk, sk_tw, BK_L) == 0);
                FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &kp_pk, &pk_tw) == 0);
            }
        }
#endif
    }

    return 0;
}
