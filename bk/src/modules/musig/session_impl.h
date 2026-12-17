/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_MUSIG_SESSION_IMPL_H
#define BK_MODULE_MUSIG_SESSION_IMPL_H

#include "keyagg.h"
#include "session.h"

/* Outputs BK_L zero bytes if the given group element is the point at infinity
 * and otherwise outputs the compressed BK_L-byte serialization. Because b is a
 * non-square mod p for bk383 and bk511, x == 0 is never on the curve, so all
 * zeros is disjoint from every valid compressed point encoding. */
static void bk_musig_ge_serialize_ext(unsigned char *out, secp256k1_ge *ge) {
    if (secp256k1_ge_is_infinity(ge)) {
        memset(out, 0, BK_L);
    } else {
        secp256k1_eckey_pubkey_serialize_compressed(ge, out);
    }
}

/* Outputs the point at infinity if the given BK_L-byte array is all zero,
 * otherwise attempts to parse the compressed BK_L-byte point serialization. */
static int bk_musig_ge_parse_ext(secp256k1_ge *ge, const unsigned char *in) {
    static const unsigned char zeros[BK_L] = { 0 };

    if (memcmp(in, zeros, sizeof(zeros)) == 0) {
        secp256k1_ge_set_infinity(ge);
        return 1;
    }
    if (!secp256k1_eckey_pubkey_parse(ge, in, BK_L)) {
        return 0;
    }
    return secp256k1_ge_is_in_correct_subgroup(ge);
}

static const unsigned char bk_musig_secnonce_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0xdc, 0xf1
};
static const unsigned char bk_musig_pubnonce_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0x3d, 0xa0
};
static const unsigned char bk_musig_aggnonce_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0xe4, 0x67
};
static const unsigned char bk_musig_session_cache_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0xe9, 0x17
};
static const unsigned char bk_musig_partial_sig_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0x1a, 0x32
};

static const unsigned char bk_musig_aux_tag[] = BK_NAME "/MuSig/aux";
static const unsigned char bk_musig_nonce_tag[] = BK_NAME "/MuSig/nonce";
static const unsigned char bk_musig_noncecoef_tag[] = BK_NAME "/MuSig/noncecoef";

static void bk_musig_secnonce_save(BK_MUSIG_SECNONCE *secnonce, const secp256k1_scalar *k, const secp256k1_ge *pk) {
    STATIC_ASSERT(sizeof(secnonce->data) == 4 + 2 * BK_L + 2 * BK_L);
    memcpy(&secnonce->data[0], bk_musig_secnonce_magic, 4);
    secp256k1_scalar_get_bytes(&secnonce->data[4], &k[0]);
    secp256k1_scalar_get_bytes(&secnonce->data[4 + BK_L], &k[1]);
    secp256k1_ge_to_bytes(&secnonce->data[4 + 2 * BK_L], pk);
}

static int bk_musig_secnonce_load(const BK_CONTEXT *ctx, secp256k1_scalar *k, secp256k1_ge *pk, const BK_MUSIG_SECNONCE *secnonce) {
    int is_zero;
    STATIC_ASSERT(sizeof(secnonce->data) == 4 + 2 * BK_L + 2 * BK_L);
    ARG_CHECK(memcmp(&secnonce->data[0], bk_musig_secnonce_magic, 4) == 0);
    /* Make sure the nonce is not invalidated by checking the scalar bytes
     * in addition to the magic. */
    is_zero = secp256k1_is_zero_array(&secnonce->data[4], 2 * BK_L);
    secp256k1_declassify(ctx, &is_zero, sizeof(is_zero));
    ARG_CHECK(!is_zero);

    secp256k1_scalar_set_bytes(&k[0], &secnonce->data[4], NULL);
    secp256k1_scalar_set_bytes(&k[1], &secnonce->data[4 + BK_L], NULL);
    secp256k1_ge_from_bytes(pk, &secnonce->data[4 + 2 * BK_L]);
    return 1;
}

/* If flag is 1, invalidate the secnonce; if flag is 0, leave it.
 * Constant-time. Flag must be 0 or 1. */
static void bk_musig_secnonce_invalidate(const BK_CONTEXT *ctx, BK_MUSIG_SECNONCE *secnonce, int flag) {
    secp256k1_memczero(secnonce->data, sizeof(secnonce->data), flag);
    /* The flag argument may be classified, making the magic and public key
     * classified. Declassify both, but never k[0] or k[1]. */
    secp256k1_declassify(ctx, secnonce->data, sizeof(bk_musig_secnonce_magic));
    secp256k1_declassify(ctx, &secnonce->data[4 + 2 * BK_L], 2 * BK_L);
}

/* Saves two group elements into a pubnonce. Requires that neither is infinity. */
static void bk_musig_pubnonce_save(BK_MUSIG_PUBNONCE *nonce, const secp256k1_ge *ges) {
    int i;
    STATIC_ASSERT(sizeof(nonce->data) == 4 + 4 * BK_L);
    memcpy(&nonce->data[0], bk_musig_pubnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_to_bytes(nonce->data + 4 + 2 * BK_L * i, &ges[i]);
    }
}

/* Loads two group elements from a pubnonce. Returns 1 unless uninitialized. */
static int bk_musig_pubnonce_load(const BK_CONTEXT *ctx, secp256k1_ge *ges, const BK_MUSIG_PUBNONCE *nonce) {
    int i;
    STATIC_ASSERT(sizeof(nonce->data) == 4 + 4 * BK_L);
    ARG_CHECK(memcmp(&nonce->data[0], bk_musig_pubnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_from_bytes(&ges[i], nonce->data + 4 + 2 * BK_L * i);
    }
    return 1;
}

static void bk_musig_aggnonce_save(BK_MUSIG_AGGNONCE *nonce, const secp256k1_ge *ges) {
    int i;
    STATIC_ASSERT(sizeof(nonce->data) == 4 + 4 * BK_L);
    memcpy(&nonce->data[0], bk_musig_aggnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_to_bytes_ext(&nonce->data[4 + 2 * BK_L * i], &ges[i]);
    }
}

static int bk_musig_aggnonce_load(const BK_CONTEXT *ctx, secp256k1_ge *ges, const BK_MUSIG_AGGNONCE *nonce) {
    int i;
    STATIC_ASSERT(sizeof(nonce->data) == 4 + 4 * BK_L);
    ARG_CHECK(memcmp(&nonce->data[0], bk_musig_aggnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_from_bytes_ext(&ges[i], &nonce->data[4 + 2 * BK_L * i]);
    }
    return 1;
}

/* A session consists of:
 * - 4-byte session cache magic
 * - BK_L-byte compressed final nonce R (includes y-parity in bit 7 of byte 0)
 * - BK_L-byte nonce coefficient b
 * - BK_L-byte signature challenge hash e
 * - BK_L-byte scalar s_part = e * tweak added to partial signatures
 */
static void bk_musig_session_save(BK_MUSIG_SESSION *session, const bk_musig_session_internal *session_i) {
    unsigned char *ptr = session->data;
    STATIC_ASSERT(sizeof(session->data) == 4 + 4 * BK_L);

    memcpy(ptr, bk_musig_session_cache_magic, 4);
    ptr += 4;
    memcpy(ptr, session_i->fin_nonce, BK_L);
    ptr += BK_L;
    secp256k1_scalar_get_bytes(ptr, &session_i->noncecoef);
    ptr += BK_L;
    secp256k1_scalar_get_bytes(ptr, &session_i->challenge);
    ptr += BK_L;
    secp256k1_scalar_get_bytes(ptr, &session_i->s_part);
}

static int bk_musig_session_load(const BK_CONTEXT *ctx, bk_musig_session_internal *session_i, const BK_MUSIG_SESSION *session) {
    const unsigned char *ptr = session->data;
    STATIC_ASSERT(sizeof(session->data) == 4 + 4 * BK_L);

    ARG_CHECK(memcmp(ptr, bk_musig_session_cache_magic, 4) == 0);
    ptr += 4;
    memcpy(session_i->fin_nonce, ptr, BK_L);
    ptr += BK_L;
    secp256k1_scalar_set_bytes(&session_i->noncecoef, ptr, NULL);
    ptr += BK_L;
    secp256k1_scalar_set_bytes(&session_i->challenge, ptr, NULL);
    ptr += BK_L;
    secp256k1_scalar_set_bytes(&session_i->s_part, ptr, NULL);
    return 1;
}

static void bk_musig_partial_sig_save(BK_MUSIG_PARTIAL_SIG *sig, const secp256k1_scalar *s) {
    STATIC_ASSERT(sizeof(sig->data) == 4 + BK_L);
    memcpy(&sig->data[0], bk_musig_partial_sig_magic, 4);
    secp256k1_scalar_get_bytes(&sig->data[4], s);
}

static int bk_musig_partial_sig_load(const BK_CONTEXT *ctx, secp256k1_scalar *s, const BK_MUSIG_PARTIAL_SIG *sig) {
    int overflow;
    STATIC_ASSERT(sizeof(sig->data) == 4 + BK_L);

    ARG_CHECK(memcmp(&sig->data[0], bk_musig_partial_sig_magic, 4) == 0);
    secp256k1_scalar_set_bytes(s, &sig->data[4], &overflow);
    /* Parsed signatures cannot overflow */
    VERIFY_CHECK(!overflow);
    return 1;
}

int BK_FN(musig_pubnonce_parse)(const BK_CONTEXT *ctx, BK_MUSIG_PUBNONCE *nonce, const unsigned char *in) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    memset(nonce, 0, sizeof(*nonce));
    ARG_CHECK(in != NULL);

    for (i = 0; i < 2; i++) {
        if (!secp256k1_eckey_pubkey_parse(&ges[i], &in[BK_L * i], BK_L)) {
            return 0;
        }
        if (!secp256k1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    bk_musig_pubnonce_save(nonce, ges);
    return 1;
}

int BK_FN(musig_pubnonce_serialize)(const BK_CONTEXT *ctx, unsigned char *out, const BK_MUSIG_PUBNONCE *nonce) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, 2 * BK_L);
    ARG_CHECK(nonce != NULL);

    if (!bk_musig_pubnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        secp256k1_eckey_pubkey_serialize_compressed(&ges[i], &out[BK_L * i]);
    }
    return 1;
}

int BK_FN(musig_aggnonce_parse)(const BK_CONTEXT *ctx, BK_MUSIG_AGGNONCE *nonce, const unsigned char *in) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    memset(nonce, 0, sizeof(*nonce));
    ARG_CHECK(in != NULL);

    for (i = 0; i < 2; i++) {
        if (!bk_musig_ge_parse_ext(&ges[i], &in[BK_L * i])) {
            return 0;
        }
    }
    bk_musig_aggnonce_save(nonce, ges);
    return 1;
}

int BK_FN(musig_aggnonce_serialize)(const BK_CONTEXT *ctx, unsigned char *out, const BK_MUSIG_AGGNONCE *nonce) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, 2 * BK_L);
    ARG_CHECK(nonce != NULL);

    if (!bk_musig_aggnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        bk_musig_ge_serialize_ext(&out[BK_L * i], &ges[i]);
    }
    return 1;
}

int BK_FN(musig_partial_sig_parse)(const BK_CONTEXT *ctx, BK_MUSIG_PARTIAL_SIG *sig, const unsigned char *in) {
    secp256k1_scalar tmp;
    int overflow;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(in != NULL);

    /* Ensure using the signature fails if parsing fails. */
    memset(sig, 0, sizeof(*sig));

    secp256k1_scalar_set_bytes(&tmp, in, &overflow);
    if (overflow) {
        return 0;
    }
    bk_musig_partial_sig_save(sig, &tmp);
    return 1;
}

int BK_FN(musig_partial_sig_serialize)(const BK_CONTEXT *ctx, unsigned char *out, const BK_MUSIG_PARTIAL_SIG *sig) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, BK_L);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(memcmp(&sig->data[0], bk_musig_partial_sig_magic, 4) == 0);

    memcpy(out, &sig->data[4], BK_L);
    return 1;
}

/* Append a length-prefixed optional byte string to a fixed buffer. */
static void bk_musig_buf_append_prefixed(
    unsigned char *buf,
    size_t *offset,
    size_t prefix_size,
    const unsigned char *data,
    unsigned char len
) {
    VERIFY_CHECK(prefix_size >= 1 && prefix_size <= 8);
    if (prefix_size > 1) {
        memset(buf + *offset, 0, prefix_size - 1);
        *offset += prefix_size - 1;
    }
    if (data != NULL) {
        buf[(*offset)++] = len;
        memcpy(buf + *offset, data, len);
        *offset += len;
    } else {
        buf[(*offset)++] = 0;
    }
}

static void bk_nonce_function_musig(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_scalar *k,
    const unsigned char *session_secrand,
    const unsigned char *msg32,
    const unsigned char *seckey,
    const unsigned char *pk_ser,
    const unsigned char *agg_pk_ser,
    const unsigned char *extra_input32
) {
    /* Max input length:
     * BK_L rand + (1 + BK_L) pk + (1 + BK_L) aggpk
     * + (1 + 8 + 32) msg + (4 + 32) extra + 1 idx = 3*BK_L + 80. */
    unsigned char input[3 * BK_L + 80];
    unsigned char rand_buf[BK_L];
    unsigned char buf[BK_L];
    const unsigned char *in_ptr;
    size_t offset = 0;
    size_t j;
    unsigned char i;

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);

    if (seckey != NULL) {
        const unsigned char *r_piece = session_secrand;
        size_t r_len = BK_L;
        bk_hash_wide(hash_ctx, rand_buf, bk_musig_aux_tag, sizeof(bk_musig_aux_tag) - 1,
                     &r_piece, &r_len, 1);
        for (j = 0; j < BK_L; j++) {
            rand_buf[j] = (unsigned char)(rand_buf[j] ^ seckey[j]);
        }
        memcpy(input + offset, rand_buf, BK_L);
        offset += BK_L;
    } else {
        memcpy(input + offset, session_secrand, BK_L);
        offset += BK_L;
    }

    bk_musig_buf_append_prefixed(input, &offset, 1, pk_ser, (unsigned char)BK_L);
    bk_musig_buf_append_prefixed(input, &offset, 1, agg_pk_ser, (unsigned char)BK_L);
    if (msg32 != NULL) {
        input[offset++] = 1;
        bk_musig_buf_append_prefixed(input, &offset, 8, msg32, 32);
    } else {
        input[offset++] = 0;
    }
    bk_musig_buf_append_prefixed(input, &offset, 4, extra_input32, 32);

    /* Reserve final byte for nonce index (0 or 1). */
    offset++;
    VERIFY_CHECK(offset <= sizeof(input));
    in_ptr = input;

    for (i = 0; i < 2; i++) {
        input[offset - 1] = i;
        bk_hash_wide(hash_ctx, buf, bk_musig_nonce_tag, sizeof(bk_musig_nonce_tag) - 1,
                     &in_ptr, &offset, 1);
        buf[0] &= 0x7f;
        secp256k1_scalar_set_bytes(&k[i], buf, NULL);
    }

    secp256k1_memclear_explicit(buf, sizeof(buf));
    secp256k1_memclear_explicit(rand_buf, sizeof(rand_buf));
    secp256k1_memclear_explicit(input, sizeof(input));
}

static int bk_musig_nonce_gen_internal(
    const BK_CONTEXT *ctx,
    BK_MUSIG_SECNONCE *secnonce,
    BK_MUSIG_PUBNONCE *pubnonce,
    const unsigned char *input_nonce,
    const unsigned char *seckey,
    const BK_PUBKEY *pubkey,
    const unsigned char *msg32,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const unsigned char *extra_input32
) {
    secp256k1_scalar k[2];
    secp256k1_ge nonce_pts[2];
    secp256k1_gej nonce_ptj[2];
    int i;
    unsigned char pk_ser[BK_L];
    unsigned char aggpk_ser[BK_L];
    const unsigned char *aggpk_ser_ptr = NULL;
    secp256k1_ge pk;
    int ret = 1;

    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    /* Check that the seckey is valid to be able to sign for it later. */
    if (seckey != NULL) {
        secp256k1_scalar sk;
        ret &= secp256k1_scalar_set_bytes_seckey(&sk, seckey);
        secp256k1_scalar_clear(&sk);
    }

    if (keyagg_cache != NULL) {
        bk_keyagg_cache_internal cache_i;
        if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
            return 0;
        }
        /* The loaded point cache_i.pk cannot be the point at infinity. */
        secp256k1_eckey_pubkey_serialize_compressed(&cache_i.pk, aggpk_ser);
        aggpk_ser_ptr = aggpk_ser;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_ser);

    bk_nonce_function_musig(secp256k1_get_hash_context(ctx), k, input_nonce, msg32, seckey, pk_ser, aggpk_ser_ptr, extra_input32);
    ret &= !secp256k1_scalar_is_zero(&k[0]);
    ret &= !secp256k1_scalar_is_zero(&k[1]);
    secp256k1_scalar_cmov(&k[0], &secp256k1_scalar_one, !ret);
    secp256k1_scalar_cmov(&k[1], &secp256k1_scalar_one, !ret);

    bk_musig_secnonce_save(secnonce, k, &pk);
    bk_musig_secnonce_invalidate(ctx, secnonce, !ret);

    /* Compute pubnonce as two gejs */
    for (i = 0; i < 2; i++) {
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &nonce_ptj[i], &k[i]);
        secp256k1_scalar_clear(&k[i]);
    }

    /* Batch convert to two public ges (guaranteed non-infinity by cmov above). */
    secp256k1_ge_set_all_gej(nonce_pts, nonce_ptj, 2);
    for (i = 0; i < 2; i++) {
        secp256k1_gej_clear(&nonce_ptj[i]);
        secp256k1_declassify(ctx, &nonce_pts[i], sizeof(nonce_pts[i]));
    }
    bk_musig_pubnonce_save(pubnonce, nonce_pts);
    secp256k1_memczero(pubnonce, sizeof(*pubnonce), !ret);
    secp256k1_declassify(ctx, pubnonce, sizeof(*pubnonce));
    return ret;
}

int BK_FN(musig_nonce_gen)(
    const BK_CONTEXT *ctx,
    BK_MUSIG_SECNONCE *secnonce,
    BK_MUSIG_PUBNONCE *pubnonce,
    unsigned char *session_secrand,
    const unsigned char *seckey,
    const BK_PUBKEY *pubkey,
    const unsigned char *msg32,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const unsigned char *extra_input32
) {
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(session_secrand != NULL);

    /* Check in constant time that session_secrand is not 0 as a
     * defense-in-depth measure against a faulty RNG. */
    ret &= !secp256k1_is_zero_array(session_secrand, BK_L);

    /* Branching on ret is only relevant when called with an invalid all-zero
     * session_secrand argument. */
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret == 0) {
        bk_musig_secnonce_invalidate(ctx, secnonce, 1);
        if (pubnonce != NULL) {
            memset(pubnonce, 0, sizeof(*pubnonce));
        }
        return 0;
    }

    ret &= bk_musig_nonce_gen_internal(ctx, secnonce, pubnonce, session_secrand, seckey, pubkey, msg32, keyagg_cache, extra_input32);

    /* Set session_secrand to zero on success to prevent accidental reuse. */
    secp256k1_memczero(session_secrand, BK_L, ret);
    return ret;
}

int BK_FN(musig_nonce_gen_counter)(
    const BK_CONTEXT *ctx,
    BK_MUSIG_SECNONCE *secnonce,
    BK_MUSIG_PUBNONCE *pubnonce,
    uint64_t nonrepeating_cnt,
    const BK_KEYPAIR *keypair,
    const unsigned char *msg32,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const unsigned char *extra_input32
) {
    unsigned char buf[BK_L] = { 0 };
    unsigned char seckey[BK_L];
    BK_PUBKEY pubkey;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(keypair != NULL);

    secp256k1_write_be64(buf, nonrepeating_cnt);
    /* keypair_sec and keypair_pub do not fail when arguments are non-NULL. */
    ret = BK_FN(keypair_sec)(ctx, seckey, keypair);
    VERIFY_CHECK(ret);
    ret = BK_FN(keypair_pub)(ctx, &pubkey, keypair);
    VERIFY_CHECK(ret);
#ifndef VERIFY
    (void)ret;
#endif
    /* Public keys are public; declassify in case keypair was just created from
     * a classified secret key. */
    secp256k1_declassify(ctx, &pubkey, sizeof(pubkey));

    ret = bk_musig_nonce_gen_internal(ctx, secnonce, pubnonce, buf, seckey, &pubkey, msg32, keyagg_cache, extra_input32);
    secp256k1_memclear_explicit(seckey, sizeof(seckey));
    return ret;
}

static int bk_musig_sum_pubnonces(const BK_CONTEXT *ctx, secp256k1_gej *summed_pubnonces, const BK_MUSIG_PUBNONCE * const *pubnonces, size_t n_pubnonces) {
    size_t i;
    int j;

    secp256k1_gej_set_infinity(&summed_pubnonces[0]);
    secp256k1_gej_set_infinity(&summed_pubnonces[1]);

    for (i = 0; i < n_pubnonces; i++) {
        secp256k1_ge nonce_pts[2];
        if (!bk_musig_pubnonce_load(ctx, nonce_pts, pubnonces[i])) {
            return 0;
        }
        for (j = 0; j < 2; j++) {
            secp256k1_gej_add_ge_var(&summed_pubnonces[j], &summed_pubnonces[j], &nonce_pts[j], NULL);
        }
    }
    return 1;
}

int BK_FN(musig_nonce_agg)(
    const BK_CONTEXT *ctx,
    BK_MUSIG_AGGNONCE *aggnonce,
    const BK_MUSIG_PUBNONCE * const *pubnonces,
    size_t n_pubnonces
) {
    secp256k1_gej aggnonce_ptsj[2];
    secp256k1_ge aggnonce_pts[2];
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(aggnonce != NULL);
    memset(aggnonce, 0, sizeof(*aggnonce));
    ARG_CHECK(pubnonces != NULL);
    ARG_CHECK(n_pubnonces > 0);
    for (i = 0; i < n_pubnonces; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
    }

    if (!bk_musig_sum_pubnonces(ctx, aggnonce_ptsj, pubnonces, n_pubnonces)) {
        return 0;
    }
    secp256k1_ge_set_all_gej_var(aggnonce_pts, aggnonce_ptsj, 2);
    bk_musig_aggnonce_save(aggnonce, aggnonce_pts);
    return 1;
}

/* hash_to_scalar(BK_NAME "/MuSig/noncecoef", ser_ext(aggnonce[0]) || ser_ext(aggnonce[1]) || ser(agg_pk) || msg32) */
static void bk_musig_compute_noncecoef(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_scalar *b,
    secp256k1_ge *aggnonce,
    const unsigned char *agg_pk_ser,
    const unsigned char *msg32
) {
    unsigned char aggnonce_ser[2][BK_L];
    unsigned char noncehash[BK_L];
    const unsigned char *piece[4];
    size_t len[4];

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    bk_musig_ge_serialize_ext(aggnonce_ser[0], &aggnonce[0]);
    bk_musig_ge_serialize_ext(aggnonce_ser[1], &aggnonce[1]);
    piece[0] = aggnonce_ser[0]; len[0] = BK_L;
    piece[1] = aggnonce_ser[1]; len[1] = BK_L;
    piece[2] = agg_pk_ser;      len[2] = BK_L;
    piece[3] = msg32;           len[3] = 32;
    bk_hash_wide(hash_ctx, noncehash, bk_musig_noncecoef_tag, sizeof(bk_musig_noncecoef_tag) - 1,
                 piece, len, 4);
    noncehash[0] &= 0x7f;
    secp256k1_scalar_set_bytes(b, noncehash, NULL);
}

/* out_nonce = nonce_pts[0] + b*nonce_pts[1] */
static void bk_effective_nonce(secp256k1_gej *out_nonce, const secp256k1_ge *nonce_pts, const secp256k1_scalar *b) {
    secp256k1_gej tmp;

    secp256k1_gej_set_ge(&tmp, &nonce_pts[1]);
    secp256k1_ecmult(out_nonce, &tmp, b, NULL);
    secp256k1_gej_add_ge_var(out_nonce, out_nonce, &nonce_pts[0], NULL);
}

static void bk_musig_nonce_process_internal(
    const BK_CONTEXT *ctx,
    unsigned char *fin_nonce,
    secp256k1_scalar *b,
    secp256k1_ge *aggnonce_pts,
    const unsigned char *agg_pk_ser,
    const unsigned char *msg32
) {
    secp256k1_ge fin_nonce_pt;
    secp256k1_gej fin_nonce_ptj;

    bk_musig_compute_noncecoef(secp256k1_get_hash_context(ctx), b, aggnonce_pts, agg_pk_ser, msg32);
    /* fin_nonce = aggnonce_pts[0] + b*aggnonce_pts[1] */
    bk_effective_nonce(&fin_nonce_ptj, aggnonce_pts, b);
    secp256k1_ge_set_gej_var(&fin_nonce_pt, &fin_nonce_ptj);
    if (secp256k1_ge_is_infinity(&fin_nonce_pt)) {
        fin_nonce_pt = secp256k1_ge_const_g;
    }
    /* Full xy encoding includes y-parity in bit 7 of byte 0; no negation needed. */
    secp256k1_eckey_pubkey_serialize_compressed(&fin_nonce_pt, fin_nonce);
}

int BK_FN(musig_nonce_process)(
    const BK_CONTEXT *ctx,
    BK_MUSIG_SESSION *session,
    const BK_MUSIG_AGGNONCE *aggnonce,
    const unsigned char *msg32,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache
) {
    bk_keyagg_cache_internal cache_i;
    secp256k1_ge aggnonce_pts[2];
    bk_musig_session_internal session_i;
    unsigned char agg_pk_ser[BK_L];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    memset(session, 0, sizeof(*session));
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(msg32 != NULL);
    ARG_CHECK(keyagg_cache != NULL);

    if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&cache_i.pk, agg_pk_ser);

    if (!bk_musig_aggnonce_load(ctx, aggnonce_pts, aggnonce)) {
        return 0;
    }

    bk_musig_nonce_process_internal(ctx, session_i.fin_nonce, &session_i.noncecoef, aggnonce_pts, agg_pk_ser, msg32);
    bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &session_i.challenge, session_i.fin_nonce, agg_pk_ser, msg32, 32);

    /* If there is a tweak, set s_part = challenge * tweak (no parity negation
     * because bk curves use full xy keys). */
    secp256k1_scalar_set_int(&session_i.s_part, 0);
    if (!secp256k1_scalar_is_zero(&cache_i.tweak)) {
        secp256k1_scalar_mul(&session_i.s_part, &session_i.challenge, &cache_i.tweak);
    }
    bk_musig_session_save(session, &session_i);
    return 1;
}

static void bk_musig_partial_sign_clear(secp256k1_scalar *sk, secp256k1_scalar *k, secp256k1_scalar *s) {
    secp256k1_scalar_clear(sk);
    secp256k1_scalar_clear(&k[0]);
    secp256k1_scalar_clear(&k[1]);
    secp256k1_scalar_clear(s);
}

int BK_FN(musig_partial_sign)(
    const BK_CONTEXT *ctx,
    BK_MUSIG_PARTIAL_SIG *partial_sig,
    BK_MUSIG_SECNONCE *secnonce,
    const BK_KEYPAIR *keypair,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const BK_MUSIG_SESSION *session
) {
    secp256k1_scalar sk;
    secp256k1_ge pk, keypair_pk;
    secp256k1_scalar k[2];
    secp256k1_scalar mu, s;
    bk_keyagg_cache_internal cache_i;
    bk_musig_session_internal session_i;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    if (partial_sig != NULL) {
        memset(partial_sig, 0, sizeof(*partial_sig));
    }

    ARG_CHECK(secnonce != NULL);
    /* Fails if the magic doesn't match or nonce was already zeroed. */
    ret = bk_musig_secnonce_load(ctx, k, &pk, secnonce);
    /* Always zero secnonce immediately to avoid nonce reuse. */
    secp256k1_memzero_explicit(secnonce, sizeof(*secnonce));
    if (!ret) {
        bk_musig_partial_sign_clear(&sk, k, &s);
        return 0;
    }

    if (partial_sig == NULL || keypair == NULL || keyagg_cache == NULL || session == NULL) {
        bk_musig_partial_sign_clear(&sk, k, &s);
        ARG_CHECK(partial_sig != NULL);
        ARG_CHECK(keypair != NULL);
        ARG_CHECK(keyagg_cache != NULL);
        ARG_CHECK(session != NULL);
    }

    if (!secp256k1_keypair_load(ctx, &sk, &keypair_pk, keypair)) {
        bk_musig_partial_sign_clear(&sk, k, &s);
        return 0;
    }
    {
        int pk_matches = secp256k1_ge_eq_var(&pk, &keypair_pk);
        if (!pk_matches) {
            bk_musig_partial_sign_clear(&sk, k, &s);
            ARG_CHECK(pk_matches);
        }
    }
    if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        bk_musig_partial_sign_clear(&sk, k, &s);
        return 0;
    }

    /* Multiply KeyAgg coefficient (no even-y negation for full xy keys). */
    bk_musig_keyaggcoef(secp256k1_get_hash_context(ctx), &mu, &cache_i, &pk);
    secp256k1_scalar_mul(&sk, &sk, &mu);

    if (!bk_musig_session_load(ctx, &session_i, session)) {
        bk_musig_partial_sign_clear(&sk, k, &s);
        return 0;
    }

    /* Sign: s = challenge * mu * sk + k[0] + noncecoef * k[1]. */
    secp256k1_scalar_mul(&s, &session_i.challenge, &sk);
    secp256k1_scalar_mul(&k[1], &session_i.noncecoef, &k[1]);
    secp256k1_scalar_add(&k[0], &k[0], &k[1]);
    secp256k1_scalar_add(&s, &s, &k[0]);
    bk_musig_partial_sig_save(partial_sig, &s);
    bk_musig_partial_sign_clear(&sk, k, &s);
    return 1;
}

int BK_FN(musig_partial_sig_verify)(
    const BK_CONTEXT *ctx,
    const BK_MUSIG_PARTIAL_SIG *partial_sig,
    const BK_MUSIG_PUBNONCE *pubnonce,
    const BK_PUBKEY *pubkey,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const BK_MUSIG_SESSION *session
) {
    bk_keyagg_cache_internal cache_i;
    bk_musig_session_internal session_i;
    secp256k1_scalar mu, e, s;
    secp256k1_gej pkj;
    secp256k1_ge nonce_pts[2];
    secp256k1_gej rj;
    secp256k1_gej tmp;
    secp256k1_ge pkp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(pubnonce != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!bk_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    if (!bk_musig_pubnonce_load(ctx, nonce_pts, pubnonce)) {
        return 0;
    }
    /* Compute effective nonce rj = nonce_pts[0] + b * nonce_pts[1] */
    bk_effective_nonce(&rj, nonce_pts, &session_i.noncecoef);

    if (!secp256k1_pubkey_load(ctx, &pkp, pubkey)) {
        return 0;
    }
    if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    bk_musig_keyaggcoef(secp256k1_get_hash_context(ctx), &mu, &cache_i, &pkp);
    secp256k1_scalar_mul(&e, &session_i.challenge, &mu);

    if (!bk_musig_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }
    /* Verify -s*G + (e*mu)*P + (R0 + b*R1) == O. */
    secp256k1_scalar_negate(&s, &s);
    secp256k1_gej_set_ge(&pkj, &pkp);
    secp256k1_ecmult(&tmp, &pkj, &e, &s);
    secp256k1_gej_add_var(&tmp, &tmp, &rj, NULL);

    return secp256k1_gej_is_infinity(&tmp);
}

int BK_FN(musig_partial_sig_agg)(
    const BK_CONTEXT *ctx,
    unsigned char *sig,
    const BK_MUSIG_SESSION *session,
    const BK_MUSIG_PARTIAL_SIG * const *partial_sigs,
    size_t n_sigs
) {
    size_t i;
    bk_musig_session_internal session_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    memset(sig, 0, 2 * BK_L);
    ARG_CHECK(session != NULL);
    ARG_CHECK(partial_sigs != NULL);
    ARG_CHECK(n_sigs > 0);
    for (i = 0; i < n_sigs; i++) {
        ARG_CHECK(partial_sigs[i] != NULL);
    }

    if (!bk_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }
    for (i = 0; i < n_sigs; i++) {
        secp256k1_scalar term;
        if (!bk_musig_partial_sig_load(ctx, &term, partial_sigs[i])) {
            return 0;
        }
        secp256k1_scalar_add(&session_i.s_part, &session_i.s_part, &term);
    }
    secp256k1_scalar_get_bytes(&sig[BK_L], &session_i.s_part);
    memcpy(&sig[0], session_i.fin_nonce, BK_L);
    return 1;
}

#endif /* BK_MODULE_MUSIG_SESSION_IMPL_H */
