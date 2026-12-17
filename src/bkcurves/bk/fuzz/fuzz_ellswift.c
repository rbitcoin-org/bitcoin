/* libFuzzer target: ElligatorSwift decode, create, encode, and XDH symmetry
 * for bk383/bk511. */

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

    /* 1. Arbitrary 2*BK_L bytes -> ellswift_decode must always yield a valid pubkey. */
    if (size >= 2 * BK_L) {
        BK_PUBKEY pk, pk2;
        unsigned char ser[BK_L];
        size_t len = sizeof(ser);
        FUZZ_CHECK(BK_FN(ellswift_decode)(ctx, &pk, data) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, ser, &len, &pk, BK_EC_COMPRESSED) == 1);
        FUZZ_CHECK(len == BK_L);
        FUZZ_CHECK(BK_FN(ec_pubkey_parse)(ctx, &pk2, ser, len) == 1);
        FUZZ_CHECK(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0);
    }

    /* 2. ellswift_create + ellswift_encode + ellswift_xdh symmetry. */
    if (size >= 2 * BK_L + 32) {
        unsigned char sk1[BK_L], sk2[BK_L];
        unsigned char ell1[2 * BK_L], ell2[2 * BK_L], ell_enc[2 * BK_L];
        const unsigned char *aux32 = data + 2 * BK_L;
        BK_PUBKEY pk1, dec1, dec_enc;
        unsigned char ser_pk[BK_L], ser_dec[BK_L];
        unsigned char xdh1[32], xdh2[32];
        size_t len;

        memcpy(sk1, data, BK_L);
        memcpy(sk2, data + BK_L, BK_L);
        sk1[0] &= 0x3f;
        sk2[0] &= 0x3f;
        if (!BK_FN(ec_seckey_verify)(ctx, sk1)) sk1[BK_L - 1] |= 1;
        if (!BK_FN(ec_seckey_verify)(ctx, sk2)) sk2[BK_L - 1] |= 1;

        FUZZ_CHECK(BK_FN(ec_pubkey_create)(ctx, &pk1, sk1) == 1);
        FUZZ_CHECK(BK_FN(ellswift_create)(ctx, ell1, sk1, aux32) == 1);
        FUZZ_CHECK(BK_FN(ellswift_create)(ctx, ell2, sk2, NULL) == 1);
        FUZZ_CHECK(BK_FN(ellswift_decode)(ctx, &dec1, ell1) == 1);

        /* Decoded full (x, y) point must match pk1 exactly (including y-parity). */
        len = BK_L;
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, ser_pk, &len, &pk1, BK_EC_COMPRESSED) == 1);
        len = BK_L;
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, ser_dec, &len, &dec1, BK_EC_COMPRESSED) == 1);
        FUZZ_CHECK(memcmp(ser_pk, ser_dec, BK_L) == 0);

        /* ellswift_encode(pk1) must also decode to exact pk1 (including y-parity). */
        FUZZ_CHECK(BK_FN(ellswift_encode)(ctx, ell_enc, &pk1, aux32) == 1);
        FUZZ_CHECK(BK_FN(ellswift_decode)(ctx, &dec_enc, ell_enc) == 1);
        len = BK_L;
        FUZZ_CHECK(BK_FN(ec_pubkey_serialize)(ctx, ser_dec, &len, &dec_enc, BK_EC_COMPRESSED) == 1);
        FUZZ_CHECK(memcmp(ser_pk, ser_dec, BK_L) == 0);

        /* Symmetric XDH (party 0 vs party 1). */
        FUZZ_CHECK(BK_FN(ellswift_xdh)(ctx, xdh1, ell1, ell2, sk1, 0,
                                       BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1);
        FUZZ_CHECK(BK_FN(ellswift_xdh)(ctx, xdh2, ell1, ell2, sk2, 1,
                                       BK_FN(ellswift_xdh_hash_function_bip324), NULL) == 1);
        FUZZ_CHECK(memcmp(xdh1, xdh2, 32) == 0);
    }

    return 0;
}
