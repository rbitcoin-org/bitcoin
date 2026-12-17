/* libFuzzer target: differential Schnorr verification comparing the fast 4D
 * Eisenstein-Antipa-GLV path (bk_ecmult_verify_4d via schnorrsig_verify)
 * against the independent 2D verification path (bk_schnorr_verify_2d). */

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

static int verify_2d_ref(
    const BK_CONTEXT *ctx,
    const unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const BK_PUBKEY *pubkey
) {
    secp256k1_scalar s, e;
    secp256k1_ge pk, rge;
    unsigned char pk_enc[BK_L];
    int over;

    secp256k1_scalar_set_bytes(&s, sig + BK_L, &over);
    if (over) {
        return 0;
    }
    if (!secp256k1_eckey_pubkey_parse(&rge, sig, BK_L)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_enc);
    bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, sig, pk_enc, msg, msglen);
    return bk_schnorr_verify_2d(&rge, &pk, &e, &s);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    BK_CONTEXT *ctx = fuzz_ctx();

    /* 1. Arbitrary (sig, pk, msg): 4D verify MUST match 2D verify bit-for-bit. */
    if (size >= 3 * BK_L) {
        const unsigned char *sig = data;
        const unsigned char *pk_in = data + 2 * BK_L;
        const unsigned char *msg = data + 3 * BK_L;
        size_t msglen = size - 3 * BK_L;
        BK_PUBKEY pk;

        if (BK_FN(ec_pubkey_parse)(ctx, &pk, pk_in, BK_L)) {
            int r4d = BK_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk);
            int r2d = verify_2d_ref(ctx, sig, msg, msglen, &pk);
            FUZZ_CHECK(r4d == r2d);
        }
    }

    /* 2. Valid sign -> verify both 4D and 2D accept, and mutated sigs agree. */
    if (size >= BK_L + 32 && BK_FN(ec_seckey_verify)(ctx, data)) {
        BK_KEYPAIR kp;
        BK_PUBKEY pk;
        unsigned char sig[2 * BK_L];
        const unsigned char *aux = data + BK_L;
        const unsigned char *msg = data + BK_L + 32;
        size_t msglen = size - (BK_L + 32);
        BK_SCHNORRSIG_EXTRAPARAMS ep =
#if BK_CURVE == 383
            BK383_SCHNORRSIG_EXTRAPARAMS_INIT;
#else
            BK511_SCHNORRSIG_EXTRAPARAMS_INIT;
#endif
        ep.ndata = (void *)aux;

        FUZZ_CHECK(BK_FN(keypair_create)(ctx, &kp, data) == 1);
        FUZZ_CHECK(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1);
        FUZZ_CHECK(BK_FN(schnorrsig_sign_custom)(ctx, sig, msg, msglen, &kp, &ep) == 1);
        FUZZ_CHECK(BK_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 1);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 1);

        /* Perturb R and s and confirm 4D == 2D == 0. */
        sig[0] ^= 0x80;
        FUZZ_CHECK(BK_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 0);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 0);
        sig[0] ^= 0x80;

        sig[2 * BK_L - 1] ^= 0x01;
        FUZZ_CHECK(BK_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 0);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 0);
    }

    return 0;
}
