/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_MUSIG_KEYAGG_IMPL_H
#define BK_MODULE_MUSIG_KEYAGG_IMPL_H

#include "keyagg.h"

static const unsigned char bk_musig_keyagg_cache_magic[4] = {
    BK_MUSIG_MAGIC_PREFIX_0, BK_MUSIG_MAGIC_PREFIX_1, 0xbb, 0xdf
};
static const unsigned char bk_musig_keyagglist_tag[] = BK_NAME "/KeyAgg list";
static const unsigned char bk_musig_keyaggcoef_tag[] = BK_NAME "/KeyAgg coefficient";

/* A keyagg cache consists of:
 * - 4-byte magic set during initialization to detect uninitialized objects
 * - 2*BK_L-byte aggregate (and potentially tweaked) public key
 * - 2*BK_L-byte "second" public key (set to infinity if not present)
 * - 32-byte hash of all public keys
 * - BK_L-byte accumulated EC tweak
 */
/* Requires that cache_i->pk is not infinity. */
static void bk_keyagg_cache_save(BK_MUSIG_KEYAGG_CACHE *cache, const bk_keyagg_cache_internal *cache_i) {
    unsigned char *ptr = cache->data;
    STATIC_ASSERT(sizeof(cache->data) == 4 + 2 * BK_L + 2 * BK_L + 32 + BK_L);
    memcpy(ptr, bk_musig_keyagg_cache_magic, 4);
    ptr += 4;
    secp256k1_ge_to_bytes(ptr, &cache_i->pk);
    ptr += 2 * BK_L;
    secp256k1_ge_to_bytes_ext(ptr, &cache_i->second_pk);
    ptr += 2 * BK_L;
    memcpy(ptr, cache_i->pks_hash, 32);
    ptr += 32;
    secp256k1_scalar_get_bytes(ptr, &cache_i->tweak);
}

static int bk_keyagg_cache_load(const BK_CONTEXT *ctx, bk_keyagg_cache_internal *cache_i, const BK_MUSIG_KEYAGG_CACHE *cache) {
    const unsigned char *ptr = cache->data;
    STATIC_ASSERT(sizeof(cache->data) == 4 + 2 * BK_L + 2 * BK_L + 32 + BK_L);
    ARG_CHECK(memcmp(ptr, bk_musig_keyagg_cache_magic, 4) == 0);
    ptr += 4;
    secp256k1_ge_from_bytes(&cache_i->pk, ptr);
    ptr += 2 * BK_L;
    secp256k1_ge_from_bytes_ext(&cache_i->second_pk, ptr);
    ptr += 2 * BK_L;
    memcpy(cache_i->pks_hash, ptr, 32);
    ptr += 32;
    secp256k1_scalar_set_bytes(&cache_i->tweak, ptr, NULL);
    return 1;
}

/* Computes pks_hash = tagged_sha256(BK_NAME "/KeyAgg list", pk[0] || ... || pk[np-1]) */
static int bk_musig_compute_pks_hash(const BK_CONTEXT *ctx, unsigned char *pks_hash, const BK_PUBKEY * const *pks, size_t np) {
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);
    secp256k1_sha256 sha;
    size_t i;

    secp256k1_sha256_initialize_tagged(hash_ctx, &sha, bk_musig_keyagglist_tag, sizeof(bk_musig_keyagglist_tag) - 1);
    for (i = 0; i < np; i++) {
        unsigned char ser[BK_L];
        size_t ser_len = sizeof(ser);
        if (!BK_FN(ec_pubkey_serialize)(ctx, ser, &ser_len, pks[i], BK_EC_COMPRESSED)) {
            secp256k1_sha256_clear(&sha);
            return 0;
        }
        VERIFY_CHECK(ser_len == sizeof(ser));
        secp256k1_sha256_write(hash_ctx, &sha, ser, sizeof(ser));
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, pks_hash);
    secp256k1_sha256_clear(&sha);
    return 1;
}

/* Compute KeyAgg coefficient which is constant 1 for the second pubkey and
 * otherwise hash_to_scalar(BK_NAME "/KeyAgg coefficient", pks_hash || ser(pk)).
 * second_pk is the point at infinity in case there is no second_pk. Assumes
 * that pk is not the point at infinity. */
static void bk_musig_keyaggcoef_internal(const secp256k1_hash_ctx *hash_ctx, secp256k1_scalar *r, const unsigned char *pks_hash, secp256k1_ge *pk, const secp256k1_ge *second_pk) {
    VERIFY_CHECK(!secp256k1_ge_is_infinity(pk));

    if (!secp256k1_ge_is_infinity(second_pk)
          && secp256k1_ge_eq_var(pk, second_pk)) {
        secp256k1_scalar_set_int(r, 1);
    } else {
        unsigned char pk_ser[BK_L];
        unsigned char buf[BK_L];
        const unsigned char *piece[2];
        size_t len[2];

        STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
        secp256k1_eckey_pubkey_serialize_compressed(pk, pk_ser);
        piece[0] = pks_hash; len[0] = 32;
        piece[1] = pk_ser;   len[1] = BK_L;
        bk_hash_wide(hash_ctx, buf, bk_musig_keyaggcoef_tag, sizeof(bk_musig_keyaggcoef_tag) - 1,
                     piece, len, 2);
        buf[0] &= 0x7f;
        secp256k1_scalar_set_bytes(r, buf, NULL);
    }
}

static void bk_musig_keyaggcoef(const secp256k1_hash_ctx *hash_ctx, secp256k1_scalar *r, const bk_keyagg_cache_internal *cache_i, secp256k1_ge *pk) {
    bk_musig_keyaggcoef_internal(hash_ctx, r, cache_i->pks_hash, pk, &cache_i->second_pk);
}

typedef struct {
    const BK_CONTEXT *ctx;
    /* pks_hash is the hash of the public keys */
    unsigned char pks_hash[32];
    const BK_PUBKEY * const *pks;
    secp256k1_ge second_pk;
} bk_musig_pubkey_agg_ecmult_data;

/* Callback for batch EC multiplication to compute keyaggcoef_0*P0 + keyaggcoef_1*P1 + ... */
static int bk_musig_pubkey_agg_callback(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *data) {
    bk_musig_pubkey_agg_ecmult_data *ctx = (bk_musig_pubkey_agg_ecmult_data *)data;
    int ret;
    ret = secp256k1_pubkey_load(ctx->ctx, pt, ctx->pks[idx]);
#ifdef VERIFY
    /* pubkey_load can't fail because the same pks have already been loaded in
     * bk_musig_compute_pks_hash. */
    VERIFY_CHECK(ret);
#else
    (void)ret;
#endif
    bk_musig_keyaggcoef_internal(secp256k1_get_hash_context(ctx->ctx), sc, ctx->pks_hash, pt, &ctx->second_pk);
    return 1;
}

int BK_FN(musig_pubkey_agg)(
    const BK_CONTEXT *ctx,
    BK_PUBKEY *agg_pk,
    BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const BK_PUBKEY * const *pubkeys,
    size_t n_pubkeys
) {
    bk_musig_pubkey_agg_ecmult_data ecmult_data;
    secp256k1_gej pkj;
    secp256k1_ge pkp;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    if (agg_pk != NULL) {
        memset(agg_pk, 0, sizeof(*agg_pk));
    }
    if (keyagg_cache != NULL) {
        memset(keyagg_cache, 0, sizeof(*keyagg_cache));
    }
    ARG_CHECK(pubkeys != NULL);
    ARG_CHECK(n_pubkeys > 0);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    ecmult_data.ctx = ctx;
    ecmult_data.pks = pubkeys;

    secp256k1_ge_set_infinity(&ecmult_data.second_pk);
    for (i = 1; i < n_pubkeys; i++) {
        if (memcmp(pubkeys[0], pubkeys[i], sizeof(*pubkeys[0])) != 0) {
            secp256k1_ge pk;
            if (!secp256k1_pubkey_load(ctx, &pk, pubkeys[i])) {
                return 0;
            }
            ecmult_data.second_pk = pk;
            break;
        }
    }

    if (!bk_musig_compute_pks_hash(ctx, ecmult_data.pks_hash, pubkeys, n_pubkeys)) {
        return 0;
    }
    if (!secp256k1_ecmult_multi_var(&ctx->error_callback, NULL, &pkj, NULL, bk_musig_pubkey_agg_callback, (void *)&ecmult_data, n_pubkeys)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&pkp, &pkj);
    /* The resulting public key is infinity only with negligible probability. */
    if (secp256k1_ge_is_infinity(&pkp)) {
        return 0;
    }
    secp256k1_fe_normalize_var(&pkp.y);
    if (keyagg_cache != NULL) {
        bk_keyagg_cache_internal cache_i;
        memset(&cache_i, 0, sizeof(cache_i));
        cache_i.pk = pkp;
        cache_i.second_pk = ecmult_data.second_pk;
        memcpy(cache_i.pks_hash, ecmult_data.pks_hash, sizeof(cache_i.pks_hash));
        secp256k1_scalar_set_int(&cache_i.tweak, 0);
        bk_keyagg_cache_save(keyagg_cache, &cache_i);
    }

    if (agg_pk != NULL) {
        /* Full xy public key: no even-y negation. */
        secp256k1_pubkey_save(agg_pk, &pkp);
    }
    return 1;
}

int BK_FN(musig_pubkey_get)(
    const BK_CONTEXT *ctx,
    BK_PUBKEY *agg_pk,
    const BK_MUSIG_KEYAGG_CACHE *keyagg_cache
) {
    bk_keyagg_cache_internal cache_i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(agg_pk != NULL);
    memset(agg_pk, 0, sizeof(*agg_pk));
    ARG_CHECK(keyagg_cache != NULL);

    if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp256k1_pubkey_save(agg_pk, &cache_i.pk);
    return 1;
}

int BK_FN(musig_pubkey_ec_tweak_add)(
    const BK_CONTEXT *ctx,
    BK_PUBKEY *output_pubkey,
    BK_MUSIG_KEYAGG_CACHE *keyagg_cache,
    const unsigned char *tweak_bytes
) {
    bk_keyagg_cache_internal cache_i;
    int overflow = 0;
    secp256k1_scalar tweak;

    VERIFY_CHECK(ctx != NULL);
    if (output_pubkey != NULL) {
        memset(output_pubkey, 0, sizeof(*output_pubkey));
    }
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(tweak_bytes != NULL);

    if (!bk_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp256k1_scalar_set_bytes(&tweak, tweak_bytes, &overflow);
    if (overflow) {
        return 0;
    }
    secp256k1_scalar_add(&cache_i.tweak, &cache_i.tweak, &tweak);
    if (!secp256k1_eckey_pubkey_tweak_add(&cache_i.pk, &tweak)) {
        return 0;
    }
    /* eckey_pubkey_tweak_add fails if cache_i.pk is infinity */
    VERIFY_CHECK(!secp256k1_ge_is_infinity(&cache_i.pk));
    bk_keyagg_cache_save(keyagg_cache, &cache_i);
    if (output_pubkey != NULL) {
        secp256k1_pubkey_save(output_pubkey, &cache_i.pk);
    }
    return 1;
}

#endif /* BK_MODULE_MUSIG_KEYAGG_IMPL_H */
