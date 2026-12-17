/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_ECDH_MAIN_H
#define BK_MODULE_ECDH_MAIN_H

#if BK_CURVE == 383
#include "../../../include/bk383_ecdh.h"
#define BK_ECDH_HASH_FUNCTION bk383_ecdh_hash_function
#elif BK_CURVE == 511
#include "../../../include/bk511_ecdh.h"
#define BK_ECDH_HASH_FUNCTION bk511_ecdh_hash_function
#else
#error "ecdh requires BK_CURVE 383 or 511"
#endif

static int ecdh_hash_function_sha256_impl(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *output,
    const unsigned char *x,
    const unsigned char *y,
    void *data
) {
    unsigned char comp[BK_L];
    secp256k1_sha256 sha;
    (void)data;

    /* Hash the bip-bk-curves compressed public key encoding (x big-endian
     * with y parity in bit 7 of byte 0). */
    memcpy(comp, x, BK_L);
    comp[0] = (unsigned char)((comp[0] & 0x7f) | ((y[BK_L - 1] & 0x01) << 7));

    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write(hash_ctx, &sha, comp, BK_L);
    secp256k1_sha256_finalize(hash_ctx, &sha, output);
    secp256k1_sha256_clear(&sha);
    secp256k1_memclear_explicit(comp, sizeof(comp));

    return 1;
}

static int ecdh_hash_function_sha256(
    unsigned char *output,
    const unsigned char *x,
    const unsigned char *y,
    void *data
) {
    return ecdh_hash_function_sha256_impl(
        secp256k1_get_hash_context(BK_FN(context_static)), output, x, y, data
    );
}

const BK_ECDH_HASH_FUNCTION BK_FN(ecdh_hash_function_sha256) = ecdh_hash_function_sha256;
const BK_ECDH_HASH_FUNCTION BK_FN(ecdh_hash_function_default) = ecdh_hash_function_sha256;

int BK_FN(ecdh)(
    const BK_CONTEXT *ctx,
    unsigned char *output,
    const BK_PUBKEY *point,
    const unsigned char *scalar,
    BK_ECDH_HASH_FUNCTION hashfp,
    void *data
) {
    int ret = 0;
    int overflow = 0;
    secp256k1_gej res;
    secp256k1_ge pt;
    secp256k1_scalar s;
    unsigned char x[BK_L];
    unsigned char y[BK_L];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(point != NULL);
    ARG_CHECK(scalar != NULL);

    if (!secp256k1_pubkey_load(ctx, &pt, point)) {
        return 0;
    }
    secp256k1_scalar_set_bytes(&s, scalar, &overflow);

    overflow |= secp256k1_scalar_is_zero(&s);
    secp256k1_scalar_cmov(&s, &secp256k1_scalar_one, overflow);

    secp256k1_ecmult_const(&res, &pt, &s);
    secp256k1_ge_set_gej(&pt, &res);

    /* Compute a hash of the point. */
    secp256k1_fe_normalize(&pt.x);
    secp256k1_fe_normalize(&pt.y);
    secp256k1_fe_get_bytes(x, &pt.x);
    secp256k1_fe_get_bytes(y, &pt.y);

    if (hashfp == NULL || hashfp == BK_FN(ecdh_hash_function_sha256)) {
        /* Use ctx-aware function by default. */
        ret = ecdh_hash_function_sha256_impl(secp256k1_get_hash_context(ctx), output, x, y, data);
    } else {
        ret = hashfp(output, x, y, data);
    }

    secp256k1_memclear_explicit(x, sizeof(x));
    secp256k1_memclear_explicit(y, sizeof(y));
    secp256k1_scalar_clear(&s);
    secp256k1_ge_clear(&pt);
    secp256k1_gej_clear(&res);

    return !!ret & !overflow;
}

#endif /* BK_MODULE_ECDH_MAIN_H */
