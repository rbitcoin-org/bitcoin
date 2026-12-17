/***********************************************************************
 * Copyright (c) 2020 Gregory Maxwell                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Constant-time verification harness for bk383/bk511 using Valgrind memcheck
 * or MemorySanitizer (via upstream's checkmem.h). Compile with -DBK_CURVE=383
 * or -DBK_CURVE=511 and -DVALGRIND (or -fsanitize=memory), then run under
 * valgrind --error-exitcode=42. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bk_impl.h"

#if !SECP256K1_CHECKMEM_ENABLED
#  error "This tool cannot be compiled without memory-checking interface (valgrind or msan)"
#endif

static void run_modinv_ctime_tests(void) {
    unsigned char buf[BK_FE_BYTES];
    secp256k1_fe a, inv, prod, one;
    int i, ok;

    for (i = 0; i < BK_FE_BYTES; i++) {
        buf[i] = (unsigned char)(i + 65);
    }
    buf[0] &= 0x3f;
    ok = secp256k1_fe_set_bytes_limit(&a, buf);
    CHECK(ok);

    /* Test constant-time field inversion (modinv64 / modinv32 on p). */
    SECP256K1_CHECKMEM_UNDEFINE(&a, sizeof(a));
    secp256k1_fe_inv(&inv, &a);
    SECP256K1_CHECKMEM_DEFINE(&a, sizeof(a));
    SECP256K1_CHECKMEM_DEFINE(&inv, sizeof(inv));
    secp256k1_fe_mul(&prod, &a, &inv);
    secp256k1_fe_set_int(&one, 1);
    CHECK(secp256k1_fe_equal(&prod, &one));

    /* Test constant-time inversion of 0 (edge case). */
    secp256k1_fe_set_int(&a, 0);
    SECP256K1_CHECKMEM_UNDEFINE(&a, sizeof(a));
    secp256k1_fe_inv(&inv, &a);
    SECP256K1_CHECKMEM_DEFINE(&inv, sizeof(inv));
    CHECK(secp256k1_fe_normalizes_to_zero(&inv));

    /* Test constant-time modinv directly on group order n (dense modulus). */
#if defined(SECP256K1_WIDEMUL_INT128)
    {
        static const secp256k1_modinv64_modinfo modinfo_n = {
            {BK_MODINV64_N},
            BK_MODINV64_N_INV62
        };
        secp256k1_modinv64_signed62 x, orig;
        memset(&orig, 0, sizeof(orig));
        for (i = 0; i < BK_MODINV64_LIMBS - 1; i++) {
            orig.v[i] = (int64_t)(0x123456789abcdef1ULL + (uint64_t)i * 0x1010101010101ULL) & (int64_t)(UINT64_MAX >> 2);
        }
        orig.v[BK_MODINV64_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV64_LIMBS - 1] >> 1;
        x = orig;
        SECP256K1_CHECKMEM_UNDEFINE(&x, sizeof(x));
        secp256k1_modinv64(&x, &modinfo_n);
        secp256k1_modinv64(&x, &modinfo_n);
        SECP256K1_CHECKMEM_DEFINE(&x, sizeof(x));
        CHECK(memcmp(&x, &orig, sizeof(x)) == 0);
    }
#elif defined(SECP256K1_WIDEMUL_INT64)
    {
        static const secp256k1_modinv32_modinfo modinfo_n = {
            {BK_MODINV32_N},
            BK_MODINV32_N_INV30
        };
        secp256k1_modinv32_signed30 x, orig;
        memset(&orig, 0, sizeof(orig));
        for (i = 0; i < BK_MODINV32_LIMBS - 1; i++) {
            orig.v[i] = (int32_t)(0x12345679UL + (uint32_t)i * 0x01010101UL) & (int32_t)(UINT32_MAX >> 2);
        }
        orig.v[BK_MODINV32_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV32_LIMBS - 1] >> 1;
        x = orig;
        SECP256K1_CHECKMEM_UNDEFINE(&x, sizeof(x));
        secp256k1_modinv32(&x, &modinfo_n);
        secp256k1_modinv32(&x, &modinfo_n);
        SECP256K1_CHECKMEM_DEFINE(&x, sizeof(x));
        CHECK(memcmp(&x, &orig, sizeof(x)) == 0);
    }
#endif
}

static void run_field_scalar_ctime_tests(void) {
    unsigned char buf[BK_FE_BYTES], buf2[BK_FE_BYTES];
    secp256k1_fe fe;
    secp256k1_scalar a, b, r, r1, r2;
    int i, ok, over, flag, low;

    for (i = 0; i < BK_FE_BYTES; i++) {
        buf[i] = (unsigned char)(i + 17);
        buf2[i] = (unsigned char)(255 - i);
    }
    buf[0] &= 0x3f;
    buf2[0] &= 0x3f;

    /* Constant-time field parsing (set_bytes_limit and set_bytes_mod),
     * including inputs with top bit set (>= p). */
    SECP256K1_CHECKMEM_UNDEFINE(buf, sizeof(buf));
    ok = secp256k1_fe_set_bytes_limit(&fe, buf);
    SECP256K1_CHECKMEM_DEFINE(&ok, sizeof(ok));
    CHECK(ok);
    secp256k1_fe_set_bytes_mod(&fe, buf);
    SECP256K1_CHECKMEM_DEFINE(&fe, sizeof(fe));
    SECP256K1_CHECKMEM_DEFINE(buf, sizeof(buf));
    {
        unsigned char over_buf[BK_FE_BYTES];
        memset(over_buf, 0xff, sizeof(over_buf));
        SECP256K1_CHECKMEM_UNDEFINE(over_buf, sizeof(over_buf));
        ok = secp256k1_fe_set_bytes_limit(&fe, over_buf);
        SECP256K1_CHECKMEM_DEFINE(&ok, sizeof(ok));
        CHECK(!ok);
        secp256k1_fe_set_bytes_mod(&fe, over_buf);
        SECP256K1_CHECKMEM_DEFINE(&fe, sizeof(fe));
    }

    /* Constant-time group byte serialization (non-infinity). */
    {
        secp256k1_ge pt = secp256k1_ge_const_g, out;
        unsigned char gbuf[2 * BK_FE_BYTES];
        SECP256K1_CHECKMEM_UNDEFINE(&pt.x, sizeof(pt.x));
        SECP256K1_CHECKMEM_UNDEFINE(&pt.y, sizeof(pt.y));
        secp256k1_ge_to_bytes(gbuf, &pt);
        secp256k1_ge_from_bytes(&out, gbuf);
        SECP256K1_CHECKMEM_DEFINE(&out, sizeof(out));
        CHECK(secp256k1_ge_eq_var(&out, &secp256k1_ge_const_g));
    }

    /* Constant-time scalar arithmetic, inversion, bit ops, and GLV split. */
    SECP256K1_CHECKMEM_UNDEFINE(buf, sizeof(buf));
    SECP256K1_CHECKMEM_UNDEFINE(buf2, sizeof(buf2));
    secp256k1_scalar_set_bytes(&a, buf, &over);
    secp256k1_scalar_set_bytes(&b, buf2, &over);
    secp256k1_scalar_add(&r, &a, &b);
    secp256k1_scalar_mul(&r, &a, &b);
    secp256k1_scalar_negate(&r, &a);
    /* Intentionally derive flag from undefined buf so bit 0 is secret while
     * bits 1..31 are defined 0, testing CT behavior of cond_negate/cadd_bit. */
    flag = (int)(buf[BK_FE_BYTES - 1] & 1);
    secp256k1_scalar_cond_negate(&r, flag);
    secp256k1_scalar_half(&r, &a);
    secp256k1_scalar_set_int(&r, 1);
    secp256k1_scalar_cadd_bit(&r, 130, flag);
    r = a;
    low = secp256k1_scalar_shr_int(&r, 7);
    SECP256K1_CHECKMEM_DEFINE(&low, sizeof(low));
    secp256k1_scalar_inverse(&r, &a);
    secp256k1_scalar_split_lambda(&r1, &r2, &a);
    SECP256K1_CHECKMEM_DEFINE(&a, sizeof(a));
    SECP256K1_CHECKMEM_DEFINE(&r, sizeof(r));
    SECP256K1_CHECKMEM_DEFINE(&r1, sizeof(r1));
    SECP256K1_CHECKMEM_DEFINE(&r2, sizeof(r2));
    {
        secp256k1_scalar prod;
        secp256k1_scalar_mul(&prod, &a, &r);
        CHECK(secp256k1_scalar_is_one(&prod));
    }
}

static void run_ecmult_ctime_tests(void) {
    secp256k1_hash_ctx hctx;
    secp256k1_ecmult_gen_context gen_ctx;
    unsigned char seed[32];
    unsigned char buf[BK_FE_BYTES];
    secp256k1_scalar k, zero;
    secp256k1_gej rj, refj, gj;
    secp256k1_ge rge, pub;
    secp256k1_fe rx, d, num;
    int i, ok;

    secp256k1_hash_ctx_init(&hctx);
    secp256k1_ecmult_gen_context_build(&gen_ctx, &hctx);

    for (i = 0; i < 32; i++) {
        seed[i] = (unsigned char)(i + 11);
    }
    for (i = 0; i < BK_FE_BYTES; i++) {
        buf[i] = (unsigned char)(i + 31);
    }
    buf[0] &= 0x3f;
    secp256k1_scalar_set_bytes(&k, buf, NULL);
    secp256k1_scalar_set_int(&zero, 0);

    /* Constant-time generator blinding with secret seed. */
    SECP256K1_CHECKMEM_UNDEFINE(seed, sizeof(seed));
    secp256k1_ecmult_gen_blind(&gen_ctx, &hctx, seed);
    SECP256K1_CHECKMEM_DEFINE(seed, sizeof(seed));

    /* Constant-time ecmult_gen_gej / ecmult_gen_ge with secret scalar (nonzero and zero). */
    SECP256K1_CHECKMEM_UNDEFINE(&k, sizeof(k));
    secp256k1_ecmult_gen_gej(&gen_ctx, &rj, &k);
    secp256k1_ecmult_gen_ge(&gen_ctx, &rge, &k);
    SECP256K1_CHECKMEM_DEFINE(&k, sizeof(k));
    SECP256K1_CHECKMEM_DEFINE(&rj, sizeof(rj));
    SECP256K1_CHECKMEM_DEFINE(&rge, sizeof(rge));

    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
    secp256k1_ecmult(&refj, &gj, &zero, &k);
    CHECK(secp256k1_gej_eq_var(&rj, &refj));
    CHECK(secp256k1_gej_eq_ge_var(&refj, &rge));

    SECP256K1_CHECKMEM_UNDEFINE(&zero, sizeof(zero));
    secp256k1_ecmult_gen_gej(&gen_ctx, &rj, &zero);
    SECP256K1_CHECKMEM_DEFINE(&zero, sizeof(zero));
    SECP256K1_CHECKMEM_DEFINE(&rj, sizeof(rj));
    CHECK(secp256k1_gej_is_infinity(&rj));

    /* Constant-time ecmult_const with public point and secret scalar (nonzero and zero). */
    pub = rge;
    SECP256K1_CHECKMEM_UNDEFINE(&k, sizeof(k));
    secp256k1_ecmult_const(&rj, &pub, &k);
    SECP256K1_CHECKMEM_DEFINE(&k, sizeof(k));
    SECP256K1_CHECKMEM_DEFINE(&rj, sizeof(rj));
    {
        secp256k1_gej pubj;
        secp256k1_gej_set_ge(&pubj, &pub);
        secp256k1_ecmult(&refj, &pubj, &k, NULL);
        CHECK(secp256k1_gej_eq_var(&rj, &refj));
    }

    SECP256K1_CHECKMEM_UNDEFINE(&zero, sizeof(zero));
    secp256k1_ecmult_const(&rj, &pub, &zero);
    SECP256K1_CHECKMEM_DEFINE(&zero, sizeof(zero));
    SECP256K1_CHECKMEM_DEFINE(&rj, sizeof(rj));
    CHECK(secp256k1_gej_is_infinity(&rj));

    /* Constant-time ecmult_const_xonly with public n/d and secret nonzero scalar. */
    secp256k1_fe_set_int(&d, 23);
    secp256k1_fe_mul(&d, &d, &secp256k1_const_beta);
    secp256k1_fe_mul(&num, &pub.x, &d);

    SECP256K1_CHECKMEM_UNDEFINE(&k, sizeof(k));
    ok = secp256k1_ecmult_const_xonly(&rx, &pub.x, NULL, &k, 0);
    SECP256K1_CHECKMEM_DEFINE(&ok, sizeof(ok));
    SECP256K1_CHECKMEM_DEFINE(&rx, sizeof(rx));
    CHECK(ok);
    {
        secp256k1_ge refge;
        secp256k1_ge_set_gej_var(&refge, &refj);
        CHECK(secp256k1_fe_equal(&rx, &refge.x));
    }

    ok = secp256k1_ecmult_const_xonly(&rx, &num, &d, &k, 1);
    SECP256K1_CHECKMEM_DEFINE(&k, sizeof(k));
    SECP256K1_CHECKMEM_DEFINE(&ok, sizeof(ok));
    SECP256K1_CHECKMEM_DEFINE(&rx, sizeof(rx));
    CHECK(ok);
    {
        secp256k1_ge refge;
        secp256k1_ge_set_gej_var(&refge, &refj);
        CHECK(secp256k1_fe_equal(&rx, &refge.x));
    }

    secp256k1_ecmult_gen_context_clear(&gen_ctx);
}

static int ctime_nonce_retry(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                             const unsigned char *algo16, void *data, unsigned int attempt) {
    (void)msg; (void)key; (void)algo16; (void)data;
    if (attempt == 0) {
        memset(nonce, 0, BK_L);
    } else if (attempt == 1) {
        memset(nonce, 0xff, BK_L);
    } else {
        memset(nonce, 0, BK_L);
        nonce[BK_L - 1] = 42;
    }
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}

static void run_api_ctime_tests(void) {
    BK_CONTEXT *ctx;
    unsigned char key_src[BK_L], key_work[BK_L], tweak_src[BK_L], tweak_work[BK_L];
    unsigned char msg[BK_L], seed[32], extra[32];
    BK_PUBKEY pubkey;
    BK_ECDSA_SIGNATURE sig;
    int i, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        key_src[i] = (unsigned char)(i + 65);
        tweak_src[i] = (unsigned char)(i + 17);
        msg[i] = (unsigned char)(i + 101);
    }
    key_src[0] &= 0x3f;
    tweak_src[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        seed[i] = (unsigned char)(i + 7);
        extra[i] = (unsigned char)(i + 41);
    }

    /* context_randomize with secret seed */
    SECP256K1_CHECKMEM_UNDEFINE(seed, sizeof(seed));
    ret = BK_FN(context_randomize)(ctx, seed);
    SECP256K1_CHECKMEM_DEFINE(seed, sizeof(seed));
    CHECK(ret == 1);

    /* ec_seckey_verify with valid, zero, and overflow (>= n) secret keys.
     * Refresh poison before every call and never copy from an undefined buffer
     * (so both Valgrind and MSan see clean test setup). */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_seckey_verify)(ctx, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_seckey_verify)(ctx, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_seckey_verify)(ctx, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* ec_pubkey_create with valid, zero, and overflow secret keys */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_pubkey_create)(ctx, &pubkey, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&pubkey, sizeof(pubkey));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_pubkey_create)(ctx, &pubkey, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&pubkey, sizeof(pubkey));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_pubkey_create)(ctx, &pubkey, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&pubkey, sizeof(pubkey));
    CHECK(ret == 0);

    /* ec_seckey_negate (valid and invalid) */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_seckey_negate)(ctx, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ec_seckey_negate)(ctx, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* ec_seckey_tweak_add (valid, invalid key, and overflow tweak >= n) */
    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(tweak_work, tweak_src, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_add)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    memcpy(tweak_work, tweak_src, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_add)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memcpy(key_work, key_src, sizeof(key_work));
    memset(tweak_work, 0xff, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_add)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* ec_seckey_tweak_mul (valid, invalid key, zero tweak, and overflow tweak >= n) */
    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(tweak_work, tweak_src, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_mul)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    memcpy(tweak_work, tweak_src, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_mul)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memcpy(key_work, key_src, sizeof(key_work));
    memset(tweak_work, 0, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_mul)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memcpy(key_work, key_src, sizeof(key_work));
    memset(tweak_work, 0xff, sizeof(tweak_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(tweak_work, sizeof(tweak_work));
    ret = BK_FN(ec_seckey_tweak_mul)(ctx, key_work, tweak_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* ecdsa_sign: valid key, extra entropy, nonce retry path, and invalid key */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ecdsa_sign)(ctx, &sig, msg, key_work, NULL, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&sig, sizeof(sig));
    CHECK(ret == 1);

    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(extra, sizeof(extra));
    ret = BK_FN(ecdsa_sign)(ctx, &sig, msg, key_work, NULL, extra);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&sig, sizeof(sig));
    SECP256K1_CHECKMEM_DEFINE(extra, sizeof(extra));
    CHECK(ret == 1);

    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ecdsa_sign)(ctx, &sig, msg, key_work, ctime_nonce_retry, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&sig, sizeof(sig));
    CHECK(ret == 1);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ecdsa_sign)(ctx, &sig, msg, key_work, NULL, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&sig, sizeof(sig));
    CHECK(ret == 0);

    BK_FN(context_destroy)(ctx);
}

#ifdef ENABLE_MODULE_SCHNORRSIG
static int ctime_schnorr_nonce_zero(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0, BK_L);
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}

static int ctime_schnorr_nonce_full(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    for (i = 0; i < BK_L; i++) {
        nonce[i] = (unsigned char)(i + 17);
    }
    nonce[0] &= 0x3f;
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}

static int ctime_schnorr_nonce_32only(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    /* Simulates a buggy 32-byte BIP340-style callback that leaves [32, BK_L) untouched. */
    for (i = 0; i < 32; i++) {
        nonce[i] = (unsigned char)(i + 33);
    }
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}

static int ctime_schnorr_nonce_hi_zero(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0, 32);
    for (i = 32; i < BK_L; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}

static int ctime_schnorr_nonce_lo_zero(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    size_t i;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    for (i = 0; i < BK_L - 32; i++) {
        nonce[i] = (unsigned char)(i + 1);
    }
    memset(nonce + BK_L - 32, 0, 32);
    SECP256K1_CHECKMEM_UNDEFINE(nonce, BK_L);
    return 1;
}
#endif

static void run_extrakeys_schnorrsig_ctime_tests(void) {
#ifdef ENABLE_MODULE_EXTRAKEYS
    BK_CONTEXT *ctx;
    unsigned char key_src[BK_L], key_work[BK_L], tweak[BK_L];
    BK_KEYPAIR kp;
    int i, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        key_src[i] = (unsigned char)(i + 53);
        tweak[i] = (unsigned char)(i + 29);
    }
    key_src[0] &= 0x3f;
    tweak[0] &= 0x3f;

    /* keypair_create: valid, zero, and overflow (>= n) secret keys */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* keypair_tweak_add: keypair secret key is poisoned; tweak is public
     * (matching upstream secp256k1_keypair_xonly_tweak_add). */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    ret = BK_FN(keypair_tweak_add)(ctx, &kp, tweak);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* keypair_tweak_add with overflow tweak (>= n) on poisoned keypair */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    memset(tweak, 0xff, sizeof(tweak));
    ret = BK_FN(keypair_tweak_add)(ctx, &kp, tweak);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

#ifdef ENABLE_MODULE_SCHNORRSIG
    {
        unsigned char sig[2 * BK_L], msg32[32], aux[32];
        BK_SCHNORRSIG_EXTRAPARAMS ep = { BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT, NULL, NULL };

        for (i = 0; i < 32; i++) {
            msg32[i] = (unsigned char)(i + 19);
            aux[i] = (unsigned char)(i + 71);
        }

        /* schnorrsig_sign32 with poisoned keypair and poisoned aux_rand */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        SECP256K1_CHECKMEM_UNDEFINE(aux, sizeof(aux));
        ret = BK_FN(schnorrsig_sign32)(ctx, sig, msg32, &kp, aux);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        SECP256K1_CHECKMEM_DEFINE(aux, sizeof(aux));
        CHECK(ret == 1);

        /* schnorrsig_sign32 with NULL aux_rand */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ret = BK_FN(schnorrsig_sign32)(ctx, sig, msg32, &kp, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 1);

        /* schnorrsig_sign_custom with empty msg (NULL, 0) */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, NULL, 0, &kp, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 1);

        /* schnorrsig_sign_custom with poisoned custom noncefp paths (zero, full,
         * 32-byte-only sentinel, high-32-zero, low-32-zero). */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ep.noncefp = ctime_schnorr_nonce_zero;
        ep.ndata = NULL;
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, msg32, 32, &kp, &ep);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 0);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ep.noncefp = ctime_schnorr_nonce_full;
        ep.ndata = NULL;
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, msg32, 32, &kp, &ep);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 1);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ep.noncefp = ctime_schnorr_nonce_32only;
        ep.ndata = NULL;
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, msg32, 32, &kp, &ep);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 0);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ep.noncefp = ctime_schnorr_nonce_hi_zero;
        ep.ndata = NULL;
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, msg32, 32, &kp, &ep);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 0);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(keypair_create)(ctx, &kp, key_work);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ep.noncefp = ctime_schnorr_nonce_lo_zero;
        ep.ndata = NULL;
        ret = BK_FN(schnorrsig_sign_custom)(ctx, sig, msg32, 32, &kp, &ep);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(sig, sizeof(sig));
        CHECK(ret == 0);
    }
#endif

    BK_FN(context_destroy)(ctx);
#endif
}

static void run_ecdh_recovery_ctime_tests(void) {
#if defined(ENABLE_MODULE_ECDH) || defined(ENABLE_MODULE_RECOVERY)
    BK_CONTEXT *ctx;
    unsigned char key_src[BK_L], key_work[BK_L];
    int i, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        key_src[i] = (unsigned char)(i + 73);
    }
    key_src[0] &= 0x3f;

#ifdef ENABLE_MODULE_ECDH
    {
        BK_PUBKEY pub;
        unsigned char out[32];

        CHECK(BK_FN(ec_pubkey_create)(ctx, &pub, key_src) == 1);

        /* ecdh with valid, zero, and overflow (>= n) secret keys */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdh)(ctx, out, &pub, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
        CHECK(ret == 1);

        memset(key_work, 0, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdh)(ctx, out, &pub, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
        CHECK(ret == 0);

        memset(key_work, 0xff, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdh)(ctx, out, &pub, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
        CHECK(ret == 0);
    }
#endif

#ifdef ENABLE_MODULE_RECOVERY
    {
        BK_ECDSA_RECOVERABLE_SIGNATURE rsig;
        unsigned char msg[BK_L], extra[32];

        for (i = 0; i < BK_L; i++) {
            msg[i] = (unsigned char)(i + 113);
        }
        for (i = 0; i < 32; i++) {
            extra[i] = (unsigned char)(i + 37);
        }

        /* ecdsa_sign_recoverable: valid, extra entropy, retry path, zero, overflow */
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(&rsig, sizeof(rsig));
        CHECK(ret == 1);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(extra, sizeof(extra));
        ret = BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, key_work, NULL, extra);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(&rsig, sizeof(rsig));
        SECP256K1_CHECKMEM_DEFINE(extra, sizeof(extra));
        CHECK(ret == 1);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, key_work, ctime_nonce_retry, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(&rsig, sizeof(rsig));
        CHECK(ret == 1);

        memset(key_work, 0, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(&rsig, sizeof(rsig));
        CHECK(ret == 0);

        memset(key_work, 0xff, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, key_work, NULL, NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(&rsig, sizeof(rsig));
        CHECK(ret == 0);
    }
#endif

    BK_FN(context_destroy)(ctx);
#endif
}

static void run_musig_ctime_tests(void) {
#ifdef ENABLE_MODULE_MUSIG
    BK_CONTEXT *ctx;
    unsigned char key_src[BK_L], key_work[BK_L];
    unsigned char sr_src[BK_L], sr_work[BK_L];
    unsigned char msg[32], extra_src[32], extra_work[32];
    BK_KEYPAIR kp;
    BK_PUBKEY pk, agg_pk;
    const BK_PUBKEY *pk_ptr[1];
    BK_MUSIG_KEYAGG_CACHE cache;
    BK_MUSIG_SECNONCE secnonce;
    BK_MUSIG_PUBNONCE pubnonce;
    const BK_MUSIG_PUBNONCE *pubnonce_ptr[1];
    BK_MUSIG_AGGNONCE aggnonce;
    BK_MUSIG_SESSION session;
    BK_MUSIG_PARTIAL_SIG partial_sig;
    int i, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        key_src[i] = (unsigned char)(i + 83);
        sr_src[i] = (unsigned char)(i + 47);
    }
    key_src[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        msg[i] = (unsigned char)(i + 19);
        extra_src[i] = (unsigned char)(i + 97);
    }

    CHECK(BK_FN(keypair_create)(ctx, &kp, key_src) == 1);
    CHECK(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1);
    pk_ptr[0] = &pk;
    pubnonce_ptr[0] = &pubnonce;
    CHECK(BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptr, 1) == 1);

    /* musig_nonce_gen with poisoned seckey, session_secrand (L bytes), extra_input32 */
    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(sr_work, sr_src, sizeof(sr_work));
    memcpy(extra_work, extra_src, sizeof(extra_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(extra_work, sizeof(extra_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, key_work, &pk, msg, &cache, extra_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* musig_nonce_gen with NULL seckey and poisoned session_secrand (L bytes) */
    memcpy(sr_work, sr_src, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, NULL, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* musig_nonce_gen with poisoned session_secrand non-zero only in tail [32, BK_L) */
    memset(sr_work, 0, sizeof(sr_work));
    sr_work[BK_L - 1] = 1;
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, NULL, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* musig_nonce_gen with invalid zero and overflow seckeys */
    memset(key_work, 0, sizeof(key_work));
    memcpy(sr_work, sr_src, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, key_work, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    memcpy(sr_work, sr_src, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, key_work, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* musig_nonce_gen with all-zero session_secrand (L bytes) */
    memset(sr_work, 0, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, NULL, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* musig_nonce_gen_counter with freshly created poisoned keypair and poisoned extra_input32 */
    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(extra_work, extra_src, sizeof(extra_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(keypair_create)(ctx, &kp, key_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP256K1_CHECKMEM_UNDEFINE(extra_work, sizeof(extra_work));
    ret = BK_FN(musig_nonce_gen_counter)(ctx, &secnonce, &pubnonce, 42, &kp, msg, &cache, extra_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* musig_partial_sign with explicitly poisoned secnonce scalars and keypair secret */
    CHECK(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptr, 1) == 1);
    CHECK(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1);
    SECP256K1_CHECKMEM_UNDEFINE(&secnonce.data[4], 2 * BK_L);
    SECP256K1_CHECKMEM_UNDEFINE(&kp.data[0], BK_L);
    ret = BK_FN(musig_partial_sign)(ctx, &partial_sig, &secnonce, &kp, &cache, &session);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&partial_sig, sizeof(partial_sig));
    CHECK(ret == 1);

    /* Also test musig_partial_sign using a secnonce produced by musig_nonce_gen. */
    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(sr_work, sr_src, sizeof(sr_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(sr_work, sizeof(sr_work));
    ret = BK_FN(musig_nonce_gen)(ctx, &secnonce, &pubnonce, sr_work, key_work, &pk, msg, &cache, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    CHECK(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pubnonce_ptr, 1) == 1);
    CHECK(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg, &cache) == 1);
    SECP256K1_CHECKMEM_UNDEFINE(&secnonce.data[4], 2 * BK_L);
    SECP256K1_CHECKMEM_UNDEFINE(&kp.data[0], BK_L);
    ret = BK_FN(musig_partial_sign)(ctx, &partial_sig, &secnonce, &kp, &cache, &session);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&partial_sig, sizeof(partial_sig));
    CHECK(ret == 1);

    BK_FN(context_destroy)(ctx);
#endif
}

static void run_ellswift_ctime_tests(void) {
#ifdef ENABLE_MODULE_ELLSWIFT
    BK_CONTEXT *ctx;
    unsigned char key_src[BK_L], key_work[BK_L];
    unsigned char aux_src[32], aux_work[32];
    unsigned char ell[2 * BK_L], out[32], prefix64[64];
    int i, party, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        key_src[i] = (unsigned char)(i + 91);
    }
    key_src[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        aux_src[i] = (unsigned char)(i + 23);
    }
    for (i = 0; i < 64; i++) {
        prefix64[i] = (unsigned char)(i + 5);
    }

    /* ellswift_create: valid key with NULL auxrnd32, valid key with poisoned auxrnd32,
     * zero key, and overflow key (>= n). */
    memcpy(key_work, key_src, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ellswift_create)(ctx, ell, key_work, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(ell, sizeof(ell));
    CHECK(ret == 1);

    memcpy(key_work, key_src, sizeof(key_work));
    memcpy(aux_work, aux_src, sizeof(aux_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(aux_work, sizeof(aux_work));
    ret = BK_FN(ellswift_create)(ctx, ell, key_work, aux_work);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(ell, sizeof(ell));
    CHECK(ret == 1);

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ellswift_create)(ctx, ell, key_work, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(ell, sizeof(ell));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ellswift_create)(ctx, ell, key_work, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(ell, sizeof(ell));
    CHECK(ret == 0);

    /* Recreate a clean public ell encoding for xdh tests. */
    CHECK(BK_FN(ellswift_create)(ctx, ell, key_src, aux_src) == 1);

    /* ellswift_xdh: both parties, both hash functions, valid/zero/overflow keys. */
    for (party = 0; party < 2; party++) {
        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ellswift_xdh)(ctx, out, ell, ell, key_work, party, BK_FN(ellswift_xdh_hash_function_bip324), NULL);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
        CHECK(ret == 1);

        memcpy(key_work, key_src, sizeof(key_work));
        SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
        ret = BK_FN(ellswift_xdh)(ctx, out, ell, ell, key_work, party, BK_FN(ellswift_xdh_hash_function_prefix), prefix64);
        SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
        CHECK(ret == 1);
    }

    memset(key_work, 0, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ellswift_xdh)(ctx, out, ell, ell, key_work, 0, BK_FN(ellswift_xdh_hash_function_bip324), NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
    CHECK(ret == 0);

    memset(key_work, 0xff, sizeof(key_work));
    SECP256K1_CHECKMEM_UNDEFINE(key_work, sizeof(key_work));
    ret = BK_FN(ellswift_xdh)(ctx, out, ell, ell, key_work, 1, BK_FN(ellswift_xdh_hash_function_prefix), prefix64);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(out, sizeof(out));
    CHECK(ret == 0);

    BK_FN(context_destroy)(ctx);
#endif
}

#ifdef ENABLE_MODULE_SILENTPAYMENTS
struct ctime_sp_label_ctx {
    unsigned char label[BK_L];
    unsigned char tweak[BK_L];
};

static const unsigned char *ctime_sp_label_lookup(const unsigned char *label_ser, const void *ctx_ptr) {
    const struct ctime_sp_label_ctx *lc = (const struct ctime_sp_label_ctx *)ctx_ptr;
    if (memcmp(lc->label, label_ser, BK_L) == 0) {
        return lc->tweak;
    }
    return NULL;
}
#endif

static void run_silentpayments_ctime_tests(void) {
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    BK_CONTEXT *ctx;
    unsigned char sender_sk_src[BK_L], sender_sk[BK_L];
    unsigned char scan_sk_src[BK_L], scan_sk[BK_L], scan2_sk[BK_L], spend_sk[BK_L];
    unsigned char outpoint36[36];
    unsigned char label_tweak[BK_L];
    BK_PUBKEY sender_pk, scan_pk, scan2_pk, spend_pk, lbl_spend_pk, gen_outs[3], gen_out_fail;
    BK_PUBKEY *gen_out_ptrs[3], *gen_out_fail_ptr[1];
    const BK_PUBKEY *prev_pk_ptrs[1];
    const BK_PUBKEY *tx_out_ptrs[2];
    BK_KEYPAIR sender_kp;
    const BK_KEYPAIR *kp_ptrs[1];
    const unsigned char *sk_ptrs[1];
    BK_SP_RECIPIENT recips[3];
    const BK_SP_RECIPIENT *recip_ptrs[3];
    BK_SP_LABEL label;
    BK_SP_PREVOUTS_SUMMARY summary;
    BK_SP_FOUND_OUTPUT found_outs[2];
    BK_SP_FOUND_OUTPUT *found_out_ptrs[2];
    struct ctime_sp_label_ctx lbl_ctx;
    uint32_t n_found;
    int i, ret;

    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_DECLASSIFY);
    CHECK(ctx != NULL);

    for (i = 0; i < BK_L; i++) {
        sender_sk_src[i] = (unsigned char)(i + 37);
        scan_sk_src[i] = (unsigned char)(i + 73);
        scan2_sk[i] = (unsigned char)(i + 97);
        spend_sk[i] = (unsigned char)(i + 109);
    }
    sender_sk_src[0] &= 0x3f;
    scan_sk_src[0] &= 0x3f;
    scan2_sk[0] &= 0x3f;
    spend_sk[0] &= 0x3f;
    for (i = 0; i < 36; i++) {
        outpoint36[i] = (unsigned char)(i * 7 + 1);
    }

    CHECK(BK_FN(ec_pubkey_create)(ctx, &sender_pk, sender_sk_src) == 1);
    CHECK(BK_FN(ec_pubkey_create)(ctx, &scan_pk, scan_sk_src) == 1);
    CHECK(BK_FN(ec_pubkey_create)(ctx, &scan2_pk, scan2_sk) == 1);
    CHECK(BK_FN(ec_pubkey_create)(ctx, &spend_pk, spend_sk) == 1);
    CHECK(BK_FN(keypair_create)(ctx, &sender_kp, sender_sk_src) == 1);
    CHECK(BK_FN(silentpayments_recipient_label_create)(ctx, &label, lbl_ctx.tweak, scan_sk_src, 0) == 1);
    CHECK(BK_FN(silentpayments_recipient_label_serialize)(ctx, lbl_ctx.label, &label) == 1);
    CHECK(BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &lbl_spend_pk, &spend_pk, &label) == 1);

    recips[0].scan_pubkey = scan_pk;  recips[0].spend_pubkey = spend_pk;     recips[0].index = 0;
    recips[1].scan_pubkey = scan2_pk; recips[1].spend_pubkey = spend_pk;     recips[1].index = 1;
    recips[2].scan_pubkey = scan_pk;  recips[2].spend_pubkey = lbl_spend_pk; recips[2].index = 2;
    for (i = 0; i < 3; i++) {
        recip_ptrs[i] = &recips[i];
        gen_out_ptrs[i] = &gen_outs[i];
    }
    prev_pk_ptrs[0] = &sender_pk;
    found_out_ptrs[0] = &found_outs[0];
    found_out_ptrs[1] = &found_outs[1];

    /* 1. silentpayments_sender_create_outputs: poisoned seckey across multiple
     *    recipient groups (valid, zero, overflow) and poisoned keypair secret.
     *    Note: secp256k1_keypair_save stores the BK_L-byte secret at data[0..BK_L-1]
     *    and the 2*BK_L-byte pubkey at data[BK_L..3*BK_L-1]. */
    memcpy(sender_sk, sender_sk_src, sizeof(sender_sk));
    sk_ptrs[0] = sender_sk;
    SECP256K1_CHECKMEM_UNDEFINE(sender_sk, sizeof(sender_sk));
    ret = BK_FN(silentpayments_sender_create_outputs)(ctx, gen_out_ptrs, recip_ptrs, 3, outpoint36, NULL, 0, sk_ptrs, 1);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(gen_outs, sizeof(gen_outs));
    CHECK(ret == 1);

    for (i = 0; i < 3; i++) CHECK(recip_ptrs[i] == &recips[i]);
    kp_ptrs[0] = &sender_kp;
    SECP256K1_CHECKMEM_UNDEFINE(&sender_kp.data[0], BK_L);
    ret = BK_FN(silentpayments_sender_create_outputs)(ctx, gen_out_ptrs, recip_ptrs, 1, outpoint36, kp_ptrs, 1, NULL, 0);
    SECP256K1_CHECKMEM_DEFINE(&sender_kp.data[0], BK_L);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&gen_outs[0], sizeof(gen_outs[0]));
    CHECK(ret == 1);

    gen_out_fail_ptr[0] = &gen_out_fail;
    memset(sender_sk, 0, sizeof(sender_sk));
    SECP256K1_CHECKMEM_UNDEFINE(sender_sk, sizeof(sender_sk));
    ret = BK_FN(silentpayments_sender_create_outputs)(ctx, gen_out_fail_ptr, recip_ptrs, 1, outpoint36, NULL, 0, sk_ptrs, 1);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memset(sender_sk, 0xff, sizeof(sender_sk));
    SECP256K1_CHECKMEM_UNDEFINE(sender_sk, sizeof(sender_sk));
    ret = BK_FN(silentpayments_sender_create_outputs)(ctx, gen_out_fail_ptr, recip_ptrs, 1, outpoint36, NULL, 0, sk_ptrs, 1);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    /* 2. silentpayments_recipient_label_create: valid, zero, and overflow scan key.
     *    label_create declassifies ret and label internally while leaving
     *    label_tweak classified (secret spend material). */
    memcpy(scan_sk, scan_sk_src, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_label_create)(ctx, &label, label_tweak, scan_sk, 0);
    CHECK(ret == 1);
    SECP256K1_CHECKMEM_DEFINE(label_tweak, sizeof(label_tweak));

    memset(scan_sk, 0, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_label_create)(ctx, &label, label_tweak, scan_sk, 1);
    CHECK(ret == 0);
    SECP256K1_CHECKMEM_DEFINE(label_tweak, sizeof(label_tweak));

    memset(scan_sk, 0xff, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_label_create)(ctx, &label, label_tweak, scan_sk, 1);
    CHECK(ret == 0);
    SECP256K1_CHECKMEM_DEFINE(label_tweak, sizeof(label_tweak));

    /* 3. silentpayments_recipient_scan_outputs: direct scan, batch label lookup
     *    scan, zero scan key, and overflow scan key. */
    CHECK(BK_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &summary, outpoint36, prev_pk_ptrs, 1) == 1);
    tx_out_ptrs[0] = &gen_outs[2];
    tx_out_ptrs[1] = &gen_outs[0];

    memcpy(scan_sk, scan_sk_src, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_scan_outputs)(ctx, found_out_ptrs, &n_found, tx_out_ptrs, 2, scan_sk, &summary, &spend_pk, NULL, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&n_found, sizeof(n_found));
    SECP256K1_CHECKMEM_DEFINE(found_outs, sizeof(found_outs));
    CHECK(ret == 1 && n_found == 1);

    memcpy(scan_sk, scan_sk_src, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_scan_outputs)(ctx, found_out_ptrs, &n_found, tx_out_ptrs, 2, scan_sk, &summary, &spend_pk, ctime_sp_label_lookup, &lbl_ctx);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    SECP256K1_CHECKMEM_DEFINE(&n_found, sizeof(n_found));
    SECP256K1_CHECKMEM_DEFINE(found_outs, sizeof(found_outs));
    CHECK(ret == 1 && n_found == 2);

    memset(scan_sk, 0, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_scan_outputs)(ctx, found_out_ptrs, &n_found, tx_out_ptrs, 1, scan_sk, &summary, &spend_pk, NULL, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    memset(scan_sk, 0xff, sizeof(scan_sk));
    SECP256K1_CHECKMEM_UNDEFINE(scan_sk, sizeof(scan_sk));
    ret = BK_FN(silentpayments_recipient_scan_outputs)(ctx, found_out_ptrs, &n_found, tx_out_ptrs, 1, scan_sk, &summary, &spend_pk, NULL, NULL);
    SECP256K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 0);

    BK_FN(context_destroy)(ctx);
#endif
}

int main(void) {
    if (!SECP256K1_CHECKMEM_RUNNING()) {
        fprintf(stderr, "This test can only usefully be run inside valgrind because it was not compiled under msan.\n");
        fprintf(stderr, "Usage: valgrind --error-exitcode=42 ./ctime_tests\n");
        return EXIT_FAILURE;
    }

    run_modinv_ctime_tests();
    run_field_scalar_ctime_tests();
    run_ecmult_ctime_tests();
    run_api_ctime_tests();
    run_extrakeys_schnorrsig_ctime_tests();
    run_ecdh_recovery_ctime_tests();
    run_musig_ctime_tests();
    run_ellswift_ctime_tests();
    run_silentpayments_ctime_tests();
    printf("bk%d: ctime tests passed\n", BK_CURVE);
    return EXIT_SUCCESS;
}
